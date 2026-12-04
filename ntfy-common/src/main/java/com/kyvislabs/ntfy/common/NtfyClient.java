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
import java.util.stream.Collectors;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class NtfyClient {
    /** ntfy shows at most three action buttons per notification. */
    public static final int MAX_ACTIONS = 3;

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    /** Attempts per publish, including the first. */
    private static final int MAX_ATTEMPTS = 3;
    private static final long MAX_RETRY_DELAY_S = 30;
    /** Statuses worth retrying: rate limited, or the server/proxy briefly unavailable. */
    private static final Set<Integer> RETRY_STATUSES = Set.of(429, 500, 502, 503, 504);

    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    private final Logger logger = LoggerFactory.getLogger("ntfy.client");

    /** Outcome of a publish or clear: success means HTTP 2xx. status is 0 when no response was received. */
    public record Result(boolean success, int status, String error) {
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
            logger.error("Unable to build the message to topic '{}'", msg.topic, e);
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
        HttpRequest request;
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(topicUrl(serverUrl, topic) + "/" + sequenceId + "/clear"))
                    .timeout(TIMEOUT)
                    .PUT(HttpRequest.BodyPublishers.noBody());
            authorizationHeader(username, password).ifPresent(v -> b.header("Authorization", v));
            request = b.build();
        } catch (Exception e) {
            logger.error("Unable to build the clear for topic '{}'", topic, e);
            return CompletableFuture.completedFuture(Result.failed(e.toString()));
        }
        return attempt(request, 1, "clear of " + sequenceId + " on topic '" + topic + "'");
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
        try {
            return publishAsync(serverUrl, msg, username, password).get().success();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private CompletableFuture<Result> attempt(HttpRequest request, int attempt, String what) {
        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .handle((response, error) -> {
                    Throwable cause = error instanceof CompletionException && error.getCause() != null
                            ? error.getCause() : error;
                    if (cause == null && response.statusCode() >= 200 && response.statusCode() < 300) {
                        return CompletableFuture.completedFuture(new Result(true, response.statusCode(), null));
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
                .header("Content-Type", "text/plain; charset=utf-8")
                .timeout(TIMEOUT)
                .POST(HttpRequest.BodyPublishers.ofString(msg.message == null ? "" : msg.message, StandardCharsets.UTF_8));

        authorizationHeader(username, password).ifPresent(value -> builder.header("Authorization", value));

        // X- names throughout: a bare "Priority" header collides with RFC 9218 and is rewritten by some proxies.
        setHeader(builder, "X-Title", msg.title);
        setHeader(builder, "X-Tags", msg.tags);
        setHeader(builder, "X-Priority", msg.priority);
        setHeader(builder, "X-Click", msg.click);
        setHeader(builder, "X-Attach", msg.attach);
        if (StringUtils.isNotBlank(msg.attach)) {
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
