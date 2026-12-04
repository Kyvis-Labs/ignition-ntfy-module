package com.kyvislabs.ntfy.gateway.profile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.inductiveautomation.ignition.common.QualifiedPath;
import com.inductiveautomation.ignition.common.alarming.AlarmEvent;
import com.inductiveautomation.ignition.common.alarming.AlarmListener;
import com.inductiveautomation.ignition.common.util.LoggerEx;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;

/**
 * Remembers which topics each alarm event was sent to, and calls back when that event is acknowledged anywhere
 * (the ntfy button, Perspective, Vision, a script), so the notification can be cleared on every phone.
 *
 * <p>Listeners are registered per alarm source and removed once none of its events are tracked. The list is saved
 * to a file, so it survives a gateway or profile restart: {@link #restore} reloads it, listens again, and asks the
 * alarm manager which events were acknowledged (or finished) while nothing was listening.
 *
 * <p>An event that finishes without an ack is not dropped at once: a shutting-down tag provider finishes all of its
 * alarms, and they come back with the same IDs on restart. It is checked again after {@link #GONE_AFTER_S}; if the
 * alarm manager still does not have it then (the tag or alarm was deleted or reconfigured), its notification is
 * cleared, as it can no longer be acknowledged.
 */
final class ClearOnAckTracker {
    private static final int MAX_TRACKED = 10_000;
    private static final long TTL_MS = TimeUnit.DAYS.toMillis(7);
    private static final long SAVE_DELAY_MS = 2_000;
    /** First look at restored events: catches acks made while the profile was stopped. */
    private static final long RESTORE_CHECK_S = 30;
    /**
     * How long an event may be missing from the alarm manager before it counts as gone. Alarms come back as their
     * tag providers start, which can be well after this profile.
     */
    private static final long GONE_AFTER_S = 300;

    record Tracked(UUID eventId, QualifiedPath source, Set<String> topics, long expires) {
    }

    private final GatewayContext context;
    private final LoggerEx log;
    private final Consumer<Tracked> onAck;
    private final Path file;
    private final ScheduledExecutorService executor;
    /** Insertion-ordered, so the oldest entries are evicted first when the cap is hit. */
    private final Map<UUID, Tracked> byEvent = new LinkedHashMap<>();
    private final Map<QualifiedPath, SourceListener> bySource = new HashMap<>();
    /** Restored, or finished without an ack: not known to the alarm manager. Value: when it counts as gone. */
    private final Map<UUID, Long> unconfirmed = new HashMap<>();
    private boolean shutdown;
    private boolean savePending;

    ClearOnAckTracker(GatewayContext context, LoggerEx log, Consumer<Tracked> onAck, Path file,
                      ScheduledExecutorService executor) {
        this.context = context;
        this.log = log;
        this.onAck = onAck;
        this.file = file;
        this.executor = executor;
    }

    void track(AlarmEvent event, Collection<String> topics) {
        if (topics.isEmpty() || event.isAcked()) {
            return;
        }
        synchronized (this) {
            if (shutdown) {
                return;
            }
            evict();
            Tracked existing = byEvent.get(event.getId());
            Set<String> merged = new HashSet<>(topics);
            if (existing != null) {
                merged.addAll(existing.topics());
            }
            add(new Tracked(event.getId(), event.getSource(), Set.copyOf(merged),
                    System.currentTimeMillis() + TTL_MS));
            unconfirmed.remove(event.getId());
            scheduleSave();
        }
    }

    /** Reloads the saved list, listens again, and schedules the checks for acks missed while stopped. */
    void restore() {
        List<Tracked> saved = load();
        if (saved.isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        synchronized (this) {
            for (Tracked t : saved) {
                if (t.expires() > now && !byEvent.containsKey(t.eventId())) {
                    add(t);
                    unconfirmed.put(t.eventId(), now + TimeUnit.SECONDS.toMillis(GONE_AFTER_S));
                }
            }
            log.debugf("Restored %d alarm events to clear on ack", unconfirmed.size());
        }
        schedule(this::reconcile, RESTORE_CHECK_S);
        schedule(this::reconcile, GONE_AFTER_S + 1);
    }

    synchronized void shutdown() {
        if (shutdown) {
            return;
        }
        shutdown = true;
        for (SourceListener listener : List.copyOf(bySource.values())) {
            removeListener(listener);
        }
        save(snapshot());
        byEvent.clear();
    }

    /**
     * Looks up the unconfirmed events: acknowledged ones are cleared, unacknowledged ones are confirmed, and ones the
     * alarm manager still does not have once their time is up are cleared too (they finished, or no longer exist).
     */
    private void reconcile() {
        Set<UUID> ids;
        synchronized (this) {
            if (shutdown || unconfirmed.isEmpty()) {
                return;
            }
            ids = Set.copyOf(unconfirmed.keySet());
        }
        List<AlarmEvent> events;
        try {
            events = context.getAlarmManager().getEvents(ids);
        } catch (Exception e) {
            log.warn("Could not look up restored alarm events", e);
            return;
        }
        Set<UUID> found = new HashSet<>();
        for (AlarmEvent event : events) {
            found.add(event.getId());
            if (event.isAcked()) {
                acknowledged(event.getId());
            } else {
                synchronized (this) {
                    unconfirmed.remove(event.getId());
                }
            }
        }
        long now = System.currentTimeMillis();
        for (UUID id : ids) {
            if (!found.contains(id)) {
                boolean gone;
                synchronized (this) {
                    Long deadline = unconfirmed.get(id);
                    gone = deadline != null && deadline <= now;
                }
                if (gone) {
                    log.debugf("Alarm event %s no longer exists; clearing its notification", id);
                    acknowledged(id);
                }
            }
        }
    }

    private void schedule(Runnable task, long delayS) {
        try {
            executor.schedule(task, delayS, TimeUnit.SECONDS);
        } catch (Exception e) {
            log.debug("Not scheduling a clear-on-ack check; the profile is stopping", e);
        }
    }

    private void acknowledged(UUID id) {
        Tracked t;
        synchronized (this) {
            t = forget(id);
        }
        if (t != null) {
            onAck.accept(t);
        }
    }

    private void finished(AlarmEvent event) {
        if (event.isAcked()) {
            acknowledged(event.getId());  // an event that cleared first finishes on its ack; onAcknowledge may not come
            return;
        }
        synchronized (this) {
            if (shutdown || !byEvent.containsKey(event.getId())) {
                return;
            }
            unconfirmed.put(event.getId(), System.currentTimeMillis() + TimeUnit.SECONDS.toMillis(GONE_AFTER_S));
        }
        schedule(this::reconcile, GONE_AFTER_S + 1);
    }

    /** Caller holds the lock. */
    private void add(Tracked t) {
        byEvent.put(t.eventId(), t);
        SourceListener listener = bySource.get(t.source());
        if (listener == null) {
            listener = new SourceListener(t.source());
            bySource.put(t.source(), listener);
            try {
                context.getAlarmManager().addListener(t.source(), listener);
            } catch (Exception e) {
                log.warn("Could not listen for acks on " + t.source() + "; it will not be cleared", e);
            }
        }
        listener.events.add(t.eventId());
    }

    /** Caller holds the lock. */
    private Tracked forget(UUID id) {
        Tracked t = byEvent.remove(id);
        unconfirmed.remove(id);
        if (t != null) {
            SourceListener listener = bySource.get(t.source());
            if (listener != null) {
                listener.events.remove(id);
                if (listener.events.isEmpty()) {
                    removeListener(listener);
                }
            }
            scheduleSave();
        }
        return t;
    }

    /** Caller holds the lock. */
    private void evict() {
        long now = System.currentTimeMillis();
        Iterator<Tracked> it = List.copyOf(byEvent.values()).iterator();
        int excess = byEvent.size() - MAX_TRACKED + 1;
        while (it.hasNext()) {
            Tracked t = it.next();
            if (excess > 0 || t.expires() < now) {
                forget(t.eventId());
                excess--;
            } else {
                break;  // ordered oldest first; the rest are newer
            }
        }
    }

    /** Caller holds the lock. */
    private void removeListener(SourceListener listener) {
        bySource.remove(listener.source);
        try {
            context.getAlarmManager().removeListener(listener.source, listener);
        } catch (Exception e) {
            log.debug("Error removing alarm listener for " + listener.source, e);
        }
    }

    // ---- persistence ----

    /** Caller holds the lock. Coalesces bursts of changes into one write. */
    private void scheduleSave() {
        if (savePending || shutdown) {
            return;
        }
        savePending = true;
        try {
            executor.schedule(() -> {
                synchronized (this) {
                    savePending = false;
                    if (!shutdown) {  // shutdown writes the final state itself
                        save(snapshot());
                    }
                }
            }, SAVE_DELAY_MS, TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            savePending = false;  // executor stopped; shutdown() saves
        }
    }

    /** Caller holds the lock. */
    private String snapshot() {
        JsonArray array = new JsonArray();
        for (Tracked t : byEvent.values()) {
            JsonObject o = new JsonObject();
            o.addProperty("event", t.eventId().toString());
            o.addProperty("source", t.source().toString());
            JsonArray topics = new JsonArray();
            t.topics().forEach(topics::add);
            o.add("topics", topics);
            o.addProperty("expires", t.expires());
            array.add(o);
        }
        return array.toString();
    }

    /** Caller holds the lock (a small file; writes are coalesced). */
    private void save(String json) {
        try {
            Files.createDirectories(file.getParent());
            Path tmp = Files.createTempFile(file.getParent(), file.getFileName().toString(), ".tmp");
            try {
                Files.writeString(tmp, json, StandardCharsets.UTF_8);
                try {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            log.warn("Could not save the clear-on-ack list to " + file, e);
        }
    }

    private List<Tracked> load() {
        List<Tracked> result = new ArrayList<>();
        if (!Files.exists(file)) {
            return result;
        }
        try {
            JsonElement root = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8));
            for (JsonElement e : root.getAsJsonArray()) {
                try {
                    JsonObject o = e.getAsJsonObject();
                    Set<String> topics = new HashSet<>();
                    o.getAsJsonArray("topics").forEach(t -> topics.add(t.getAsString()));
                    result.add(new Tracked(UUID.fromString(o.get("event").getAsString()),
                            QualifiedPath.parse(o.get("source").getAsString()), Set.copyOf(topics),
                            o.get("expires").getAsLong()));
                } catch (Exception bad) {
                    log.debug("Skipping an unreadable clear-on-ack entry: " + e, bad);
                }
            }
        } catch (Exception e) {
            log.warn("Could not read the clear-on-ack list " + file + "; starting empty", e);
        }
        return result;
    }

    private final class SourceListener implements AlarmListener {
        final QualifiedPath source;
        final Set<UUID> events = new HashSet<>();

        SourceListener(QualifiedPath source) {
            this.source = source;
        }

        @Override
        public void onActive(AlarmEvent event) {
        }

        @Override
        public void onClear(AlarmEvent event) {
        }

        @Override
        public void onAcknowledge(AlarmEvent event) {
            acknowledged(event.getId());
        }

        @Override
        public void onFinished(AlarmEvent event) {
            finished(event);
        }
    }
}
