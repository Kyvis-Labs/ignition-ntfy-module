package com.kyvislabs.ntfy.gateway.profile;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.inductiveautomation.ignition.common.alarming.EventData;
import com.inductiveautomation.ignition.common.alarming.config.CommonAlarmProperties;
import com.inductiveautomation.ignition.common.config.PropertySet;
import com.inductiveautomation.ignition.common.config.PropertySetBuilder;
import com.inductiveautomation.ignition.common.util.LoggerEx;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;
import com.kyvislabs.ntfy.common.NtfyClient;
import org.apache.commons.lang3.StringUtils;

/**
 * Streams the profile's ack topic and acknowledges the alarms named in each signed "Ack Alarm" message.
 *
 * <p>On first connect it replays the last hour of the topic, so acks pressed while the gateway or profile was down
 * are not lost (acking an already-acked event is a no-op); after that it resumes from the last message id seen.
 *
 * <p>The stream is read asynchronously through a line subscriber, so stopping it is a matter of cancelling the
 * subscription, which closes the connection. No thread ever sits in a blocking socket read: neither
 * {@code HttpURLConnection} nor JDK 17's {@code ofInputStream()} can be woken from one before the next keepalive.
 */
public class NtfyAckSubscriber {
    /** ntfy sends a keepalive every 45 s by default; silence past this means a dead connection. */
    private static final long IDLE_TIMEOUT_MS = 150_000;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final long MIN_BACKOFF_MS = 1_000;
    private static final long MAX_BACKOFF_MS = 60_000;
    private static final String INITIAL_SINCE = "1h";
    private static final int SEEN_IDS = 512;

    private final GatewayContext context;
    private final String streamBaseUrl;
    private final String authorization;
    private final AckTokens tokens;
    /** Called with the token and the events actually acknowledged (may be null). */
    private final BiConsumer<AckTokens.AckToken, List<UUID>> onAcked;
    private final LoggerEx logger;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).build();
    private final Thread thread;
    private final ScheduledExecutorService watchdog;
    /** Recently handled message ids: a replay can deliver the same message twice in one stream. */
    private final Set<String> seenIds = Collections.synchronizedSet(Collections.newSetFromMap(new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > SEEN_IDS;
        }
    }));

    private volatile boolean running = true;
    private volatile Session session;
    private volatile String lastMessageId;

    public NtfyAckSubscriber(GatewayContext context, String profileName, String serverUrl, String topic,
                             String username, String password, AckTokens tokens,
                             BiConsumer<AckTokens.AckToken, List<UUID>> onAcked) {
        this.context = context;
        this.streamBaseUrl = NtfyClient.topicUrl(serverUrl, topic) + "/json";
        this.authorization = NtfyClient.authorizationHeader(username, password).orElse(null);
        this.tokens = tokens;
        this.onAcked = onAcked;
        this.logger = LoggerEx.newBuilder().build(String.format("Ntfy.%s.AckSubscriber", profileName));
        this.thread = new Thread(this::run, "ntfy-ack-" + profileName);
        this.thread.setDaemon(true);
        this.watchdog = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ntfy-ack-watchdog-" + profileName);
            t.setDaemon(true);
            return t;
        });
    }

    public void start() {
        thread.start();
        watchdog.scheduleWithFixedDelay(this::checkIdle, 15, 15, TimeUnit.SECONDS);
    }

    /** Stops the subscriber and closes its connection. */
    public void shutdown() {
        running = false;
        watchdog.shutdownNow();
        Session s = session;
        if (s != null) {
            s.close(new CancellationException("shutdown"));
        }
        thread.interrupt();
    }

    /** Keepalives arrive regularly, so silence means a dead connection TCP has not noticed: force a reconnect. */
    private void checkIdle() {
        Session s = session;
        if (s != null && s.streaming && System.currentTimeMillis() - s.lastActivity > IDLE_TIMEOUT_MS) {
            logger.warnf("No data from the ack topic for %d s; reconnecting", IDLE_TIMEOUT_MS / 1000);
            s.close(new IOException("idle timeout"));
        }
    }

    private void run() {
        long backoff = MIN_BACKOFF_MS;
        while (running) {
            try {
                if (stream()) {
                    backoff = MIN_BACKOFF_MS;
                }
            } catch (InterruptedException e) {
                // shutdown
            } catch (Exception e) {
                if (running) {
                    logger.warnf("Ack stream lost: %s", e.toString());
                }
            } finally {
                Session s = session;
                if (s != null && s.streaming) {
                    backoff = MIN_BACKOFF_MS;  // the connection was good; only consecutive failures back off
                }
                session = null;
            }

            if (!running) {
                break;
            }
            logger.debugf("Reconnecting in %d ms", backoff);
            try {
                Thread.sleep(backoff);
            } catch (InterruptedException e) {
                break;
            }
            backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
        }
        logger.debug("Ack subscriber stopped");
    }

    /**
     * Subscribes and waits until the stream ends, fails, or is closed. Returns true if the server accepted the
     * subscription.
     */
    private boolean stream() throws Exception {
        String since = lastMessageId != null ? lastMessageId : INITIAL_SINCE;
        HttpRequest.Builder request = HttpRequest.newBuilder()
                .uri(URI.create(streamBaseUrl + "?since=" + URLEncoder.encode(since, StandardCharsets.UTF_8)))
                .timeout(CONNECT_TIMEOUT)  // applies until the response headers arrive
                .GET();
        if (authorization != null) {
            request.header("Authorization", authorization);
        }

        Session s = new Session();
        session = s;
        if (!running) {
            return false;
        }

        CompletableFuture<HttpResponse<Void>> response = http.sendAsync(request.build(), info -> {
            if (info.statusCode() >= 200 && info.statusCode() <= 299) {
                if (info.headers().firstValue("X-Messages-Truncated").filter("1"::equals).isPresent()) {
                    // ntfy 2.28+ caps a replay at 10 MB per topic and keeps the newest messages.
                    logger.warnf("The ack topic replay (since=%s) was cut short by the ntfy server: older acks "
                            + "were dropped, so alarms acknowledged from a phone in that window may still be "
                            + "unacknowledged. Use an ack topic that carries only acks.", since);
                }
                s.lastActivity = System.currentTimeMillis();
                s.streaming = true;
                return HttpResponse.BodySubscribers.fromLineSubscriber(s);
            }
            return HttpResponse.BodySubscribers.replacing(null);
        });
        response.whenComplete((r, ex) -> {
            if (ex != null) {
                s.done.completeExceptionally(ex);
            } else {
                s.done.complete(null);
            }
        });

        try {
            s.done.get();
        } catch (InterruptedException e) {
            s.close(e);
            throw e;
        } catch (ExecutionException e) {
            if (!running || e.getCause() instanceof CancellationException) {
                return s.streaming;
            }
            throw (e.getCause() instanceof Exception cause) ? cause : e;
        }

        if (response.isDone() && !response.isCompletedExceptionally()) {
            int status = response.join().statusCode();
            if (status < 200 || status > 299) {
                String hint = status == 401 || status == 403
                        ? " (check the profile's username/password or token can read the ack topic)" : "";
                logger.errorf("Ack topic subscription refused: HTTP %d%s", status, hint);
                return false;
            }
        }
        logger.debug("Ack stream ended");
        return s.streaming;
    }

    /** One connection's worth of stream state; {@link #close} cancels the subscription, closing the connection. */
    private final class Session implements Flow.Subscriber<String> {
        final CompletableFuture<Void> done = new CompletableFuture<>();
        volatile Flow.Subscription subscription;
        volatile boolean streaming;
        volatile long lastActivity;

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            if (done.isDone()) {
                subscription.cancel();
            } else {
                logger.debugf("Subscribed to ack topic (since=%s)", lastMessageId != null ? lastMessageId : INITIAL_SINCE);
                subscription.request(Long.MAX_VALUE);
            }
        }

        @Override
        public void onNext(String line) {
            if (done.isDone() || !running) {
                return;
            }
            lastActivity = System.currentTimeMillis();
            logger.trace(line);
            try {
                handleLine(line);
            } catch (Exception e) {
                logger.error("Error handling ack message", e);
            }
        }

        @Override
        public void onError(Throwable t) {
            done.completeExceptionally(t);
        }

        @Override
        public void onComplete() {
            done.complete(null);
        }

        void close(Throwable reason) {
            done.completeExceptionally(reason);
            Flow.Subscription sub = subscription;
            if (sub != null) {
                sub.cancel();
            }
        }
    }

    private void handleLine(String line) {
        JsonObject msg;
        try {
            msg = JsonParser.parseString(line).getAsJsonObject();
        } catch (JsonParseException | IllegalStateException e) {
            logger.warnf("Ignoring a line that is not a JSON object: %s", StringUtils.abbreviate(line, 200));
            return;
        }
        if (!"message".equals(string(msg, "event"))) {
            return;  // open, keepalive, message_clear, message_delete, poll_request
        }
        String id = string(msg, "id");
        if (id != null) {
            lastMessageId = id;
            if (!seenIds.add(id)) {
                return;
            }
        }

        String body = StringUtils.trimToEmpty(string(msg, "message"));
        var token = tokens.verify(body);
        if (token.isEmpty()) {
            logger.debugf("Ignoring message %s: not a valid ack", id);
            return;
        }

        var ack = token.get();
        PropertySet eventData = new PropertySetBuilder().set(CommonAlarmProperties.AckUser, ack.user()).build();
        // acknowledgeBulk returns the events it could NOT acknowledge (already acked, cleared away, or unknown).
        Set<UUID> notAcked = context.getAlarmManager().acknowledgeBulk(ack.events(), new EventData(eventData));
        List<UUID> acked = ack.events().stream()
                .filter(e -> notAcked == null || !notAcked.contains(e))
                .toList();
        int failed = ack.events().size() - acked.size();
        if (!acked.isEmpty()) {
            logger.infof("Acknowledged %d alarm event(s) for %s (message %s)", acked.size(), ack.user(), id);
            if (onAcked != null) {
                try {
                    onAcked.accept(ack, acked);
                } catch (Exception e) {
                    logger.error("Error in ack callback", e);
                }
            }
        }
        if (failed > 0) {
            logger.debugf("%d event(s) not acknowledged for %s (already acked or no longer live): %s",
                    failed, ack.user(), notAcked);
        }
    }

    private static String string(JsonObject obj, String member) {
        JsonElement e = obj.get(member);
        return e == null || e.isJsonNull() || !e.isJsonPrimitive() ? null : e.getAsString();
    }
}
