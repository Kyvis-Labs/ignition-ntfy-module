package com.kyvislabs.ntfy.gateway.profile;

import com.inductiveautomation.ignition.alarming.common.notification.BasicNotificationProfileProperty;
import com.inductiveautomation.ignition.alarming.common.notification.NotificationProfileProperty;
import com.inductiveautomation.ignition.alarming.notification.AlarmNotificationProfile;
import com.inductiveautomation.ignition.alarming.notification.AlarmNotificationProfileConfig;
import com.inductiveautomation.ignition.alarming.notification.NotificationContext;
import com.inductiveautomation.ignition.common.TypeUtilities;
import com.inductiveautomation.ignition.common.WellKnownPathTypes;
import com.inductiveautomation.ignition.common.alarming.AlarmEvent;
import com.inductiveautomation.ignition.common.alarming.config.AlarmProperty;
import com.inductiveautomation.ignition.common.audit.AuditRecord;
import com.inductiveautomation.ignition.common.config.FallbackPropertyResolver;
import com.inductiveautomation.ignition.common.expressions.parsing.Parser;
import com.inductiveautomation.ignition.common.expressions.parsing.StringParser;
import com.inductiveautomation.ignition.common.model.ApplicationScope;
import com.inductiveautomation.ignition.common.model.values.QualifiedValue;
import com.inductiveautomation.ignition.common.sqltags.model.types.DataQuality;
import com.inductiveautomation.ignition.common.user.ContactType;
import com.inductiveautomation.ignition.common.util.LoggerEx;
import com.inductiveautomation.ignition.gateway.audit.AuditProfile;
import com.inductiveautomation.ignition.gateway.audit.AuditRecordBuilder;
import com.inductiveautomation.ignition.gateway.config.DecodedResource;
import com.inductiveautomation.ignition.gateway.config.ExtensionPointConfig;
import com.inductiveautomation.ignition.gateway.expressions.AlarmEventCollectionExpressionParseContext;
import com.inductiveautomation.ignition.gateway.expressions.FormattedExpressionParseContext;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;
import com.inductiveautomation.ignition.gateway.model.ProfileStatus;
import com.inductiveautomation.ignition.gateway.secrets.Secret;
import com.inductiveautomation.ignition.gateway.secrets.SecretConfig;
import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;
import com.kyvislabs.ntfy.common.scripting.AbstractScriptModule.SequenceAction;
import com.kyvislabs.ntfy.gateway.GatewayHook;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.MDC;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static com.kyvislabs.ntfy.gateway.profile.NtfyNotificationExtensionPoint.NTFY;

public class NtfyNotificationProfile implements AlarmNotificationProfile {

    /** Block properties a per-alarm custom property (CustomNtfy*) can override. */
    private static final Map<NotificationProfileProperty<?>, AlarmProperty<String>> OVERRIDES = Map.of(
            NtfyProperties.TITLE, NtfyProperties.CUSTOM_TITLE,
            NtfyProperties.TAGS, NtfyProperties.CUSTOM_TAGS,
            NtfyProperties.PRIORITY, NtfyProperties.CUSTOM_PRIORITY,
            NtfyProperties.CLICK_ACTION, NtfyProperties.CUSTOM_CLICK,
            NtfyProperties.ATTACH, NtfyProperties.CUSTOM_ATTACH,
            NtfyProperties.ACTIONS, NtfyProperties.CUSTOM_ACTIONS,
            NtfyProperties.ICON, NtfyProperties.CUSTOM_ICON);

    private final GatewayContext context;
    private final String auditProfileName;
    private final String profileName;
    private final String serverUrl;
    private final String ackTopic;
    private final String username;
    private final String password;
    private final ScheduledExecutorService executor = newExecutor();
    private volatile ProfileStatus profileStatus = ProfileStatus.UNKNOWN;
    private final LoggerEx log;
    private NtfyAckSubscriber ackSubscriber;
    private AckTokens ackTokens;
    private final NtfyClient ntfyClient = new NtfyClient();
    private final ClearOnAckTracker clearTracker;
    private static final long HEALTH_INTERVAL_S = 60;

    private Map<String, String> contextMap;

    public NtfyNotificationProfile(GatewayContext context,
                                   DecodedResource<ExtensionPointConfig<AlarmNotificationProfileConfig, ?>> profileRecord,
                                   NtfyNotificationProfileResource settingsRecord) {
        this.context = context;
        this.profileName = profileRecord.name();
        this.serverUrl = settingsRecord.serverUrl();
        this.ackTopic = settingsRecord.ackTopic();
        this.username = settingsRecord.username();
        SecretConfig passwordConfig = settingsRecord.password();
        String resolvedPassword = null;
        if (passwordConfig != null) {
            try {
                Secret<?> secret = Secret.create(context, passwordConfig);
                resolvedPassword = secret.getPlaintext().getAsString();
            } catch (Exception e) {
                LoggerEx.newBuilder().build(getClass()).error("Error resolving password secret", e);
            }
        }
        this.password = resolvedPassword;
        this.auditProfileName = settingsRecord.auditProfileName();
        this.log = LoggerEx.newBuilder().build(String.format("Ntfy.%s.Profile", this.profileName));
        this.clearTracker = new ClearOnAckTracker(context, log, this::clearNotifications,
                clearOnAckFile(context, profileName), executor);
    }

    /** One thread; delayed one-off tasks (saves, post-restart checks) are dropped on shutdown, not waited for. */
    private static ScheduledExecutorService newExecutor() {
        ScheduledThreadPoolExecutor e = new ScheduledThreadPoolExecutor(1);
        e.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
        return e;
    }

    /** One file per profile name, in the module's local config directory. */
    private static Path clearOnAckFile(GatewayContext context, String profileName) {
        String safe = profileName.replaceAll("[^A-Za-z0-9_-]", "_");
        String hash = Integer.toHexString(profileName.hashCode());
        return context.getSystemManager().getModuleConfigLocalDir(GatewayHook.MODULE_ID)
                .resolve("clear-on-ack").resolve(safe + "-" + hash + ".json");
    }

    @Override
    public String getName() {
        return profileName;
    }

    @Override
    public String getProfileType() {
        return NtfyNotificationExtensionPoint.TYPE_ID;
    }

    @Override
    public Collection<NotificationProfileProperty<?>> getProperties() {
        return List.of(
                NtfyProperties.MESSAGE,
                NtfyProperties.THROTTLED_MESSAGE,
                NtfyProperties.TITLE,
                NtfyProperties.PRIORITY,
                NtfyProperties.TAGS,
                NtfyProperties.MARKDOWN,
                NtfyProperties.CLICK_ACTION,
                NtfyProperties.ACTIONS,
                NtfyProperties.ATTACH,
                NtfyProperties.FILENAME,
                NtfyProperties.ICON,
                NtfyProperties.EMAIL,
                NtfyProperties.CALL,
                NtfyProperties.UPDATE_IN_PLACE,
                NtfyProperties.CLEAR_ON_ACK,
                NtfyProperties.TEST_MODE);
    }

    @Override
    public ProfileStatus getStatus() {
        return profileStatus;
    }

    @Override
    public Collection<ContactType> getSupportedContactTypes() {
        return List.of(NTFY);
    }

    @Override
    public void onShutdown() {
        NtfyProfiles.unregister(this);
        executor.shutdown();
        clearTracker.shutdown();
        if (ackSubscriber != null) {
            ackSubscriber.shutdown();
        }
    }

    @Override
    public void setContextMap(Map<String, String> contextMap) {
        this.contextMap = contextMap;
    }

    @Override
    public void onStartup() {
        profileStatus = ProfileStatus.STARTING;
        clearTracker.restore();
        if (!StringUtils.isBlank(ackTopic)) {
            this.ackTokens = AckTokens.get(context);
            this.ackSubscriber = new NtfyAckSubscriber(context, profileName, serverUrl, ackTopic,
                    username, password, ackTokens, this::auditAck);
            this.ackSubscriber.start();
        }
        NtfyProfiles.register(this);
        executor.scheduleWithFixedDelay(this::checkHealth, 0, HEALTH_INTERVAL_S, TimeUnit.SECONDS);
    }

    /**
     * Profile status follows the server: RUNNING while it answers and accepts the credentials, ERRORED with the
     * reason otherwise. Only changes are logged.
     */
    private void checkHealth() {
        // Async: never hold the profile's executor, which also evaluates notifications.
        ntfyClient.checkAsync(serverUrl, username, password).thenAccept(r -> {
            ProfileStatus previous = profileStatus;
            if (r.success()) {
                if (previous.getState() == ProfileStatus.ERRORED.getState()) {
                    log.infof("ntfy server %s is reachable again", serverUrl);
                }
                profileStatus = ProfileStatus.RUNNING;
            } else {
                if (previous.getState() != ProfileStatus.ERRORED.getState()
                        || !r.error().equals(previous.getErrorDetails())) {
                    log.warnf("ntfy server %s: %s", serverUrl, r.error());
                }
                profileStatus = new ProfileStatus(ProfileStatus.ERRORED.getState(),
                        ProfileStatus.ERRORED.getMessage(), r.error());
            }
        });
    }

    /** Audit record for each alarm event acknowledged through the ntfy Ack button. */
    private void auditAck(AckTokens.AckToken token, List<UUID> acked) {
        for (UUID event : acked) {
            writeAudit("Ntfy acknowledgement", "evt:" + event, token.user().toString(), true);
        }
    }

    /** Publishes with this profile's server and credentials; used by system.ntfy.sendMessage(profile=...). */
    /** Publishes a scripted message with this profile's server and credentials. */
    public NtfyClient.Result publish(NtfyMessage message) {
        return NtfyClient.await(ntfyClient.publishAsync(serverUrl, message, username, password));
    }

    /** Clears or deletes a notification by sequence ID with this profile's server and credentials. */
    public NtfyClient.Result sequence(SequenceAction action, String topic, String sequenceId) {
        return NtfyClient.await(action == SequenceAction.DELETE
                ? ntfyClient.deleteAsync(serverUrl, topic, sequenceId, username, password)
                : ntfyClient.clearAsync(serverUrl, topic, sequenceId, username, password));
    }

    @Override
    public void sendNotification(final NotificationContext notificationContext) {
        executor.execute(() -> {
            if (contextMap != null) {
                MDC.setContextMap(contextMap);
            } else {
                MDC.clear();
            }

            CompletableFuture<Void> sent;
            try {
                sent = send(notificationContext);
            } catch (Throwable t) {
                log.error("Error sending ntfy notification", t);
                sent = CompletableFuture.completedFuture(null);
            }
            // Always release the pipeline, even when an expression or a send blows up.
            sent.whenComplete((ignored, error) -> {
                if (error != null) {
                    log.error("Error sending ntfy notification", error);
                }
                notificationContext.notificationDone();
            });
        });
    }

    /** Evaluates the block once, then publishes to every topic of the user in parallel. */
    private CompletableFuture<Void> send(NotificationContext nc) {
        List<String> topics = nc.getUser().getContactInfo().stream()
                .filter(contactInfo -> NTFY.getContactType().equals(contactInfo.getContactType()))
                .map(contactInfo -> StringUtils.trimToEmpty(contactInfo.getValue()))
                .filter(StringUtils::isNotEmpty)
                .distinct()
                .toList();

        List<AlarmEvent> events = nc.getAlarmEvents();
        Evaluator ev = new Evaluator(nc);
        NtfyMessage base = new NtfyMessage(null, ev.message());
        base.title = ev.eval(NtfyProperties.TITLE);
        base.priority = ev.eval(NtfyProperties.PRIORITY);
        base.tags = ev.eval(NtfyProperties.TAGS);
        base.click = ev.eval(NtfyProperties.CLICK_ACTION);
        base.attach = ev.eval(NtfyProperties.ATTACH);
        base.filename = ev.eval(NtfyProperties.FILENAME);
        base.icon = ev.eval(NtfyProperties.ICON);
        base.actions = generateActionsString(nc, ev.eval(NtfyProperties.ACTIONS));
        base.markdown = flag(nc, NtfyProperties.MARKDOWN, false);
        String email = ev.eval(NtfyProperties.EMAIL);
        String call = ev.eval(NtfyProperties.CALL);

        // One alarm event per notification: its UUID as the sequence ID makes later notifications for the same
        // event (clear, ack) replace this one on the phone, and lets an ack anywhere clear it.
        AlarmEvent single = events.size() == 1 ? events.get(0) : null;
        boolean inPlace = single != null && flag(nc, NtfyProperties.UPDATE_IN_PLACE, true);
        if (inPlace) {
            base.sequenceId = single.getId().toString();
        }
        boolean clearOnAck = inPlace && flag(nc, NtfyProperties.CLEAR_ON_ACK, true);

        if (flag(nc, NtfyProperties.TEST_MODE, false)) {
            log.infof("""
                            THIS PROFILE IS RUNNING IN TEST MODE. The following WOULD have been sent to %s:
                            Message: %s, Title=%s, Priority=%s, Tags=%s, SequenceId=%s, Actions=%s""",
                    topics, base.message, base.title, base.priority, base.tags, base.sequenceId, base.actions);
            return CompletableFuture.completedFuture(null);
        }

        if (topics.isEmpty()) {
            log.debugf("User %s has no ntfy topic contact info; nothing sent", nc.getUser());
            return CompletableFuture.completedFuture(null);
        }

        Collection<String> delivered = new ConcurrentLinkedQueue<>();
        List<CompletableFuture<Void>> sends = new ArrayList<>();
        for (int i = 0; i < topics.size(); i++) {
            String topic = topics.get(i);
            NtfyMessage msg = base.withTopic(topic);
            if (i == 0) {
                // ntfy e-mails or calls once per publish: only ask once per notification, not once per topic.
                msg.email = email;
                msg.call = call;
            }
            log.debugf("Sending an alarm notification to %s via topic %s [message=%s, title=%s, sequenceId=%s]",
                    nc.getUser(), topic, msg.message, msg.title, msg.sequenceId);
            sends.add(ntfyClient.publishAsync(serverUrl, msg, username, password).thenAccept(result -> {
                if (result.success()) {
                    delivered.add(topic);
                }
                audit(result.success(), String.format("Ntfy message to topic %s", topic), nc);
            }));
        }

        return CompletableFuture.allOf(sends.toArray(CompletableFuture[]::new)).thenRun(() -> {
            if (clearOnAck) {
                clearTracker.track(single, List.copyOf(delivered));
            }
        });
    }

    /** Called when a tracked alarm event is acknowledged anywhere: dismiss it on every topic it went to. */
    private void clearNotifications(ClearOnAckTracker.Tracked tracked) {
        for (String topic : tracked.topics()) {
            log.debugf("Alarm event %s acknowledged; clearing it on topic %s", tracked.eventId(), topic);
            ntfyClient.clearAsync(serverUrl, topic, tracked.eventId().toString(), username, password);
        }
    }

    private static boolean flag(NotificationContext nc, BasicNotificationProfileProperty<Boolean> property,
                                boolean fallback) {
        Boolean value = nc.getOrDefault(property);
        return value == null ? fallback : value;
    }

    private void audit(boolean success, String eventDesc, NotificationContext notificationContext) {
        for (AlarmEvent event : notificationContext.getAlarmEvents()) {
            writeAudit(eventDesc,
                    event.getSource().extend(WellKnownPathTypes.Event, event.getId().toString()).toString(),
                    notificationContext.getUser().getPath().toString(), success);
        }
    }

    private void writeAudit(String action, String target, String actor, boolean success) {
        if (StringUtils.isBlank(auditProfileName)) {
            return;
        }
        try {
            AuditProfile p = context.getAuditManager().getProfile(auditProfileName);
            if (p == null) {
                return;
            }
            AuditRecord r = new AuditRecordBuilder()
                    .setAction(action)
                    .setActionTarget(target)
                    .setActionValue(success ? "SUCCESS" : "FAILURE")
                    .setActor(actor)
                    .setActorHost(profileName)
                    .setOriginatingContext(ApplicationScope.GATEWAY)
                    .setOriginatingSystem("Alarming")
                    .setStatusCode(success ? DataQuality.GOOD_DATA.getIntValue() : 0)
                    .setTimestamp(new Date())
                    .build();
            p.audit(r);
        } catch (Exception e) {
            log.error("Error auditing event.", e);
        }
    }

    /** Expression evaluation for one notification; the parser and parse context are built once. */
    private final class Evaluator {
        private final NotificationContext nc;
        private final Parser parser = new StringParser();
        private final FormattedExpressionParseContext parseContext;

        Evaluator(NotificationContext nc) {
            this.nc = nc;
            FallbackPropertyResolver resolver = new FallbackPropertyResolver(
                    context.getAlarmManager().getPropertyResolver());
            this.parseContext = new FormattedExpressionParseContext(
                    new AlarmEventCollectionExpressionParseContext(resolver, nc.getAlarmEvents()));
        }

        /** The body: the throttled message for several events, else the alarm's custom message or the block's. */
        String message() {
            List<AlarmEvent> events = nc.getAlarmEvents();
            if (events.size() > 1) {
                return evaluate(NtfyProperties.THROTTLED_MESSAGE, nc.getOrDefault(NtfyProperties.THROTTLED_MESSAGE));
            }
            String custom = events.isEmpty() ? null : events.get(0).get(NtfyProperties.CUSTOM_MESSAGE);
            return evaluate(NtfyProperties.MESSAGE,
                    StringUtils.isBlank(custom) ? nc.getOrDefault(NtfyProperties.MESSAGE) : custom);
        }

        /** A block property, overridden by the first alarm's custom property when that is set. */
        String eval(BasicNotificationProfileProperty<String> property) {
            String expression = null;
            AlarmProperty<String> override = OVERRIDES.get(property);
            if (override != null && !nc.getAlarmEvents().isEmpty()) {
                expression = nc.getAlarmEvents().get(0).get(override);
            }
            if (StringUtils.isBlank(expression)) {
                expression = nc.getOrDefault(property);
            }
            return evaluate(property, expression);
        }

        private String evaluate(BasicNotificationProfileProperty<String> property, String expression) {
            if (expression == null) {
                return null;
            }
            String evaluated = expression;
            try {
                QualifiedValue value = parser.parse(expression, parseContext).execute();
                if (value.getQuality().isGood()) {
                    evaluated = TypeUtilities.toString(value.getValue());
                }
            } catch (Exception e) {
                log.errorf("Error parsing expression '%s'.", expression, e);
            }
            log.tracef("%s evaluated to '%s'.", property, evaluated);
            return evaluated;
        }
    }

    /**
     * Puts the "Ack Alarm" button first (so it survives the three-action limit) when an ack topic is configured.
     * The button covers every unacknowledged event in the notification, so a consolidated notification acks all
     * of its alarms; a notification about already-acknowledged events gets no button.
     * The phone posts it without credentials, so the ack topic must be writable anonymously (write-only is enough);
     * the signed token is what makes it trustworthy.
     */
    private String generateActionsString(NotificationContext notificationContext, String actions) {
        if (ackTokens == null) {
            return actions;
        }
        try {
            List<UUID> events = notificationContext.getAlarmEvents().stream()
                    .filter(e -> !e.isAcked())
                    .map(AlarmEvent::getId)
                    .distinct()
                    .toList();
            if (events.isEmpty()) {
                return actions;
            }
            if (events.size() > AckTokens.MAX_EVENTS) {
                log.warnf("Notification has %d alarm events; the Ack button will only cover the first %d",
                        events.size(), AckTokens.MAX_EVENTS);
                events = events.subList(0, AckTokens.MAX_EVENTS);
            }
            String token = ackTokens.create(events, notificationContext.getUser().getPath());
            String ackAction = String.format("http, Ack Alarm, %s, method=POST, body=%s, clear=true",
                    NtfyClient.topicUrl(serverUrl, ackTopic), token);
            String result = StringUtils.isBlank(actions) ? ackAction : ackAction + "; " + actions;
            log.debugf("Actions - %s", result);
            return result;
        } catch (Exception ex) {
            log.error("Error generating the Ack action; sending without it", ex);
            return actions;
        }
    }
}
