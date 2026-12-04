package com.kyvislabs.ntfy.common;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class NtfyClient {
    /** ntfy shows at most three action buttons per notification. */
    public static final int MAX_ACTIONS = 3;

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    /** A file upload may take a while on a slow uplink. */
    private static final Duration UPLOAD_TIMEOUT = Duration.ofSeconds(120);
    /** Attempts per publish, including the first. */
    private static final int MAX_ATTEMPTS = 3;
    private static final long MAX_RETRY_DELAY_S = 30;
    /** Statuses worth retrying: rate limited, or the server/proxy briefly unavailable. */
    private static final Set<Integer> RETRY_STATUSES = Set.of(429, 500, 502, 503, 504);

    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final Logger logger = LoggerFactory.getLogger("ntfy.client");

    /** ntfy's rule for topics and sequence IDs. */
    private static final Pattern ID = Pattern.compile("[-_A-Za-z0-9]{1,64}");

    /**
     * Outcome of a publish, clear or delete: success means HTTP 2xx; status is 0 when no response was received.
     * For a successful publish, id is ntfy's message ID and sequenceId the ID to update, clear or delete it by
     * (the message ID when none was given).
     */
    public record Result(boolean success, int status, String error, String id, String sequenceId) {
        public Result(boolean success, int status, String error) {
            this(success, status, error, null, null);
        }

        static Result failed(String error) {
            return new Result(false, 0, error);
        }
    }

    /**
     * Publishes a message, retrying up to {@value #MAX_ATTEMPTS} times on network errors, 429 and 5xx (honouring
     * Retry-After, capped at {@value #MAX_RETRY_DELAY_S} s). Never completes exceptionally; failures are logged
     * and returned as an unsuccessful {@link Result}.
     */
    public CompletableFuture<Result> publishAsync(String serverUrl, NtfyMessage msg, String username, String password) {
        HttpRequest request;
        try {
            request = buildPublish(serverUrl, msg, username, password);
        } catch (Exception e) {
            logger.error("Unable to build the message to topic '{}': {}", msg.topic, e.getMessage());
            return CompletableFuture.completedFuture(Result.failed(e.toString()));
        }
        return attempt(request, 1, "message to topic '" + msg.topic + "'");
    }

    /**
     * Dismisses the notification with this sequence ID on every device subscribed to the topic
     * ({@code PUT /<topic>/<sequence id>/clear}). Same retry and failure handling as {@link #publishAsync}.
     */
    public CompletableFuture<Result> clearAsync(String serverUrl, String topic, String sequenceId,
                                                String username, String password) {
        return sequenceAsync("PUT", "/clear", "clear", serverUrl, topic, sequenceId, username, password);
    }

    /**
     * Deletes the notification with this sequence ID from every device subscribed to the topic, and from the
     * server's cache ({@code DELETE /<topic>/<sequence id>}). Same retry and failure handling as {@link #publishAsync}.
     */
    public CompletableFuture<Result> deleteAsync(String serverUrl, String topic, String sequenceId,
                                                 String username, String password) {
        return sequenceAsync("DELETE", "", "delete", serverUrl, topic, sequenceId, username, password);
    }

    private CompletableFuture<Result> sequenceAsync(String method, String suffix, String what, String serverUrl,
                                                    String topic, String sequenceId, String username,
                                                    String password) {
        String t = StringUtils.trimToEmpty(topic);
        String seq = StringUtils.trimToEmpty(sequenceId);
        if (!ID.matcher(t).matches() || !ID.matcher(seq).matches()) {
            String error = "invalid topic or sequence ID (1-64 letters, digits, '-' or '_'): '" + t + "', '" + seq + "'";
            logger.error("Unable to {} on ntfy: {}", what, error);
            return CompletableFuture.completedFuture(Result.failed(error));
        }
        HttpRequest request;
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(topicUrl(serverUrl, t) + "/" + seq + suffix))
                    .timeout(TIMEOUT)
                    .method(method, HttpRequest.BodyPublishers.noBody());
            authorizationHeader(username, password).ifPresent(v -> b.header("Authorization", v));
            request = b.build();
        } catch (Exception e) {
            logger.error("Unable to build the {} for topic '{}'", what, t, e);
            return CompletableFuture.completedFuture(Result.failed(e.toString()));
        }
        return attempt(request, 1, what + " of " + seq + " on topic '" + t + "'");
    }

    /**
     * Checks that the server answers and accepts the credentials: {@code GET /v1/health} with the same
     * Authorization as a publish (ntfy rejects bad credentials there with 401). No retries. A 404 is treated as
     * healthy (a server too old to have the endpoint). Never completes exceptionally.
     */
    public CompletableFuture<Result> checkAsync(String serverUrl, String username, String password) {
        HttpRequest request;
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(StringUtils.stripEnd(StringUtils.trimToEmpty(serverUrl), "/") + "/v1/health"))
                    .timeout(TIMEOUT)
                    .GET();
            authorizationHeader(username, password).ifPresent(v -> b.header("Authorization", v));
            request = b.build();
        } catch (Exception e) {
            return CompletableFuture.completedFuture(Result.failed("invalid server URL: " + e.getMessage()));
        }
        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .handle((response, error) -> {
                    if (error != null) {
                        Throwable cause = error instanceof CompletionException && error.getCause() != null
                                ? error.getCause() : error;
                        return Result.failed("unreachable: " + cause);
                    }
                    int status = response.statusCode();
                    if ((status >= 200 && status < 300) || status == 404) {
                        return new Result(true, status, null);
                    }
                    String why = status == 401 || status == 403 ? "credentials rejected" : "unexpected response";
                    return new Result(false, status, why + ": HTTP " + status + " "
                            + StringUtils.abbreviate(StringUtils.normalizeSpace(response.body()), 200));
                });
    }

    /** Synchronous publish, kept for the scripting API. Returns true only on HTTP 2xx. Never throws. */
    public boolean sendMessage(String serverUrl, String topic, String message, String title, String tags, String priority, String clickAction, String attach, String actions, String icon, String username, String password) {
        NtfyMessage m = new NtfyMessage(topic, message);
        m.title = title;
        m.tags = tags;
        m.priority = priority;
        m.click = clickAction;
        m.attach = attach;
        m.actions = actions;
        m.icon = icon;
        return send(serverUrl, m, username, password);
    }

    public boolean send(String serverUrl, NtfyMessage msg, String username, String password) {
        return await(publishAsync(serverUrl, msg, username, password)).success();
    }

    /** Waits for a publish, clear or delete. Never throws. */
    public static Result await(CompletableFuture<Result> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.failed("interrupted");
        } catch (Exception e) {
            return Result.failed(e.toString());
        }
    }

    private CompletableFuture<Result> attempt(HttpRequest request, int attempt, String what) {
        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .handle((response, error) -> {
                    Throwable cause = error instanceof CompletionException && error.getCause() != null
                            ? error.getCause() : error;
                    if (cause == null && response.statusCode() >= 200 && response.statusCode() < 300) {
                        return CompletableFuture.completedFuture(success(response));
                    }

                    boolean retryable = cause != null
                            ? cause instanceof IOException
                            : RETRY_STATUSES.contains(response.statusCode());
                    String detail = cause != null ? cause.toString()
                            : "HTTP " + response.statusCode() + " "
                            + StringUtils.abbreviate(StringUtils.normalizeSpace(response.body()), 500);

                    if (retryable && attempt < MAX_ATTEMPTS) {
                        long delay = retryDelaySeconds(response, attempt);
                        logger.warn("ntfy {} failed ({}); retry {}/{} in {} s",
                                what, detail, attempt, MAX_ATTEMPTS - 1, delay);
                        return CompletableFuture.supplyAsync(() -> null,
                                        CompletableFuture.delayedExecutor(delay, TimeUnit.SECONDS))
                                .thenCompose(ignored -> attempt(request, attempt + 1, what));
                    }

                    if (cause != null) {
                        logger.error("Unable to send ntfy {}: {}", what, detail);
                    } else {
                        logger.error("ntfy rejected the {}: {}", what, detail);
                    }
                    return CompletableFuture.completedFuture(
                            new Result(false, response == null ? 0 : response.statusCode(), detail));
                })
                .thenCompose(f -> f);
    }

    /** A 2xx result, with the message and sequence IDs when the body is a published message. */
    private static Result success(HttpResponse<String> response) {
        String id = null;
        String sequenceId = null;
        try {
            JsonElement body = JsonParser.parseString(StringUtils.defaultString(response.body()));
            if (body.isJsonObject()) {
                JsonObject o = body.getAsJsonObject();
                id = o.has("id") ? o.get("id").getAsString() : null;
                sequenceId = o.has("sequence_id") ? o.get("sequence_id").getAsString() : id;
            }
        } catch (RuntimeException ignored) {
            // Not JSON (e.g. a proxy's empty 200): still a success, just without IDs.
        }
        return new Result(true, response.statusCode(), null, id, sequenceId);
    }

    /** Retry-After (seconds form) when the server sent one, else 1 s, 2 s, ...; capped. */
    private static long retryDelaySeconds(HttpResponse<?> response, int attempt) {
        if (response != null) {
            Optional<String> header = response.headers().firstValue("Retry-After");
            if (header.isPresent()) {
                try {
                    return Math.max(1, Math.min(MAX_RETRY_DELAY_S, Long.parseLong(header.get().trim())));
                } catch (NumberFormatException ignored) {
                    // HTTP-date form: fall through to the default backoff
                }
            }
        }
        return Math.min(MAX_RETRY_DELAY_S, 1L << (attempt - 1));
    }

    private static HttpRequest buildPublish(String serverUrl, NtfyMessage msg, String username, String password) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(topicUrl(serverUrl, msg.topic)))
                .timeout(msg.file == null ? TIMEOUT : UPLOAD_TIMEOUT);
        if (msg.file != null) {
            if (StringUtils.isNotBlank(msg.attach)) {
                throw new IllegalArgumentException("give either a file or an attach URL, not both");
            }
            // The body is the file, so the text travels in a header; ntfy turns a literal \n back into a newline.
            builder.header("Content-Type", "application/octet-stream")
                    .PUT(HttpRequest.BodyPublishers.ofByteArray(msg.file));
            if (msg.message != null) {
                setHeader(builder, "X-Message", msg.message.replace("\r\n", "\n").replace("\n", "\\n"));
            }
            // Always named: without a name, a small UTF-8 file would be taken as the message text.
            builder.header("X-Filename", headerValue(StringUtils.defaultIfBlank(msg.filename, "attachment")));
        } else {
            builder.header("Content-Type", "text/plain; charset=utf-8")
                    .POST(HttpRequest.BodyPublishers.ofString(msg.message == null ? "" : msg.message,
                            StandardCharsets.UTF_8));
        }

        authorizationHeader(username, password).ifPresent(value -> builder.header("Authorization", value));

        // X- names throughout: a bare "Priority" header collides with RFC 9218 and is rewritten by some proxies.
        setHeader(builder, "X-Title", msg.title);
        setHeader(builder, "X-Tags", msg.tags);
        setHeader(builder, "X-Priority", msg.priority);
        setHeader(builder, "X-Click", msg.click);
        setHeader(builder, "X-Attach", msg.attach);
        if (msg.file == null && StringUtils.isNotBlank(msg.attach)) {
            // Only with Attach: on its own, Filename makes ntfy store the message BODY as a file attachment.
            setHeader(builder, "X-Filename", msg.filename);
        }
        setHeader(builder, "X-Actions", limitActions(msg.actions));
        setHeader(builder, "X-Icon", msg.icon);
        setHeader(builder, "X-Email", msg.email);
        setHeader(builder, "X-Call", msg.call);
        setHeader(builder, "X-Delay", msg.delay);
        setHeader(builder, "X-Sequence-ID", msg.sequenceId);
        if (msg.markdown) {
            builder.header("X-Markdown", "yes");
        }
        if (Boolean.FALSE.equals(msg.cache)) {
            builder.header("X-Cache", "no");
        }
        if (Boolean.FALSE.equals(msg.firebase)) {
            builder.header("X-Firebase", "no");
        }
        return builder.build();
    }

    public static String topicUrl(String serverUrl, String topic) {
        return StringUtils.stripEnd(StringUtils.trimToEmpty(serverUrl), "/") + "/" + StringUtils.trimToEmpty(topic);
    }

    /**
     * Basic auth when a username is set; with a blank username the password is treated as an ntfy access token
     * (tk_...) and sent as a Bearer token.
     */
    public static Optional<String> authorizationHeader(String username, String password) {
        if (StringUtils.isBlank(password)) {
            return Optional.empty();
        }
        if (StringUtils.isBlank(username)) {
            return Optional.of("Bearer " + password.trim());
        }
        String credentials = username + ":" + password;
        return Optional.of("Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Makes a value safe for an HTTP header: control characters (newlines from expressions) become spaces, and
     * anything outside printable ASCII is sent RFC 2047 encoded, which ntfy decodes for every parameter.
     */
    public static String headerValue(String value) {
        String cleaned = value.replaceAll("\\p{Cntrl}+", " ").trim();
        if (cleaned.chars().allMatch(c -> c >= 0x20 && c < 0x7f)) {
            return cleaned;
        }
        return "=?UTF-8?B?" + Base64.getEncoder().encodeToString(cleaned.getBytes(StandardCharsets.UTF_8)) + "?=";
    }

    /** Drops empty entries and keeps the first {@link #MAX_ACTIONS}. */
    public static String limitActions(String actions) {
        if (StringUtils.isBlank(actions)) {
            return null;
        }
        return Arrays.stream(actions.split(";"))
                .map(String::trim)
                .filter(StringUtils::isNotEmpty)
                .limit(MAX_ACTIONS)
                .collect(Collectors.joining("; "));
    }

    private static void setHeader(HttpRequest.Builder builder, String name, String value) {
        if (!StringUtils.isBlank(value)) {
            builder.header(name, headerValue(value));
        }
    }
}
