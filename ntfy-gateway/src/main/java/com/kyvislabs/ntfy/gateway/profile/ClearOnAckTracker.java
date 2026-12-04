package com.kyvislabs.ntfy.gateway.profile;

import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import com.inductiveautomation.ignition.common.QualifiedPath;
import com.inductiveautomation.ignition.common.alarming.AlarmEvent;
import com.inductiveautomation.ignition.common.alarming.AlarmListener;
import com.inductiveautomation.ignition.common.util.LoggerEx;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;

/**
 * Remembers which topics each alarm event was sent to, and calls back when that event is acknowledged anywhere
 * (the ntfy button, Perspective, Vision, a script), so the notification can be cleared on every phone.
 *
 * <p>Listeners are registered per alarm source and removed once none of its events are tracked. Tracking lives
 * in memory: an ack after a gateway restart does not clear (the phone's own Ack button still dismisses its copy).
 */
final class ClearOnAckTracker {
    private static final int MAX_TRACKED = 10_000;
    private static final long TTL_MS = TimeUnit.DAYS.toMillis(7);

    record Tracked(UUID eventId, QualifiedPath source, Set<String> topics, long expires) {
    }

    private final GatewayContext context;
    private final LoggerEx log;
    private final Consumer<Tracked> onAck;
    /** Insertion-ordered, so the oldest entries are evicted first when the cap is hit. */
    private final Map<UUID, Tracked> byEvent = new LinkedHashMap<>();
    private final Map<QualifiedPath, SourceListener> bySource = new HashMap<>();
    private boolean shutdown;

    ClearOnAckTracker(GatewayContext context, LoggerEx log, Consumer<Tracked> onAck) {
        this.context = context;
        this.log = log;
        this.onAck = onAck;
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
            byEvent.put(event.getId(), new Tracked(event.getId(), event.getSource(), Set.copyOf(merged),
                    System.currentTimeMillis() + TTL_MS));

            SourceListener listener = bySource.get(event.getSource());
            if (listener == null) {
                listener = new SourceListener(event.getSource());
                bySource.put(event.getSource(), listener);
                try {
                    context.getAlarmManager().addListener(event.getSource(), listener);
                } catch (Exception e) {
                    log.warn("Could not listen for acks on " + event.getSource() + "; it will not be cleared", e);
                }
            }
            listener.events.add(event.getId());
        }
    }

    synchronized void shutdown() {
        shutdown = true;
        for (SourceListener listener : List.copyOf(bySource.values())) {
            removeListener(listener);
        }
        byEvent.clear();
    }

    private void acknowledged(AlarmEvent event) {
        Tracked t;
        synchronized (this) {
            t = forget(event.getId());
        }
        if (t != null) {
            onAck.accept(t);
        }
    }

    private void finished(AlarmEvent event) {
        if (event.isAcked()) {
            acknowledged(event);  // an event that cleared first finishes on its ack; onAcknowledge may not come
        } else {
            synchronized (this) {
                forget(event.getId());
            }
        }
    }

    /** Caller holds the lock. */
    private Tracked forget(UUID id) {
        Tracked t = byEvent.remove(id);
        if (t != null) {
            SourceListener listener = bySource.get(t.source());
            if (listener != null) {
                listener.events.remove(id);
                if (listener.events.isEmpty()) {
                    removeListener(listener);
                }
            }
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
            acknowledged(event);
        }

        @Override
        public void onFinished(AlarmEvent event) {
            finished(event);
        }
    }
}
