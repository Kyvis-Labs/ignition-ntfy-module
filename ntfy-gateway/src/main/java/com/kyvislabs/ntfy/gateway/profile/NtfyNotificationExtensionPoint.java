package com.kyvislabs.ntfy.gateway.profile;

import com.inductiveautomation.ignition.alarming.notification.AlarmNotificationProfile;
import com.inductiveautomation.ignition.alarming.notification.AlarmNotificationProfileConfig;
import com.inductiveautomation.ignition.alarming.notification.AlarmNotificationProfileExtensionPoint;
import com.inductiveautomation.ignition.common.i18n.LocalizedString;
import com.inductiveautomation.ignition.common.user.ContactType;
import com.inductiveautomation.ignition.gateway.audit.AuditProfileType;
import com.inductiveautomation.ignition.gateway.config.DecodedResource;
import com.inductiveautomation.ignition.gateway.config.ExtensionPointConfig;
import com.inductiveautomation.ignition.gateway.config.ValidationErrors;
import com.inductiveautomation.ignition.gateway.dataroutes.openapi.SchemaUtil;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;
import com.inductiveautomation.ignition.gateway.web.nav.ExtensionPointResourceForm;
import com.inductiveautomation.ignition.gateway.web.nav.WebUiComponent;

import java.net.URI;
import java.util.Optional;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;

public class NtfyNotificationExtensionPoint
        extends AlarmNotificationProfileExtensionPoint<NtfyNotificationProfileResource> {

    public static final String TYPE_ID = "NtfyType";
    public static final ContactType NTFY =
            new ContactType("Ntfy", new LocalizedString("NtfyNotification.ContactType.Ntfy"));

    public NtfyNotificationExtensionPoint() {
        super(TYPE_ID,
                "NtfyNotification.NtfyNotificationProfileType.Name",
                "NtfyNotification.NtfyNotificationProfileType.Description",
                NtfyNotificationProfileResource.class);

        addReferenceProperty(
                "auditProfileName",
                builder -> builder
                        .value(NtfyNotificationProfileResource::auditProfileName)
                        .targetType(AuditProfileType.RESOURCE_TYPE)
                        .onUpdate((oldResource, newName) ->
                                new NtfyNotificationProfileResource(
                                        oldResource.serverUrl(),
                                        oldResource.ackTopic(),
                                        oldResource.username(),
                                        oldResource.password(),
                                        newName
                                )
                        )
        );
    }

    @Override
    public AlarmNotificationProfile createNewProfile(
            GatewayContext gatewayContext,
            DecodedResource<ExtensionPointConfig<AlarmNotificationProfileConfig, ?>> decodedResource,
            NtfyNotificationProfileResource profileResource) throws Exception {
        return new NtfyNotificationProfile(gatewayContext, decodedResource, profileResource);
    }

    @Override
    protected void validate(NtfyNotificationProfileResource settings, ValidationErrors.Builder errors) {
        super.validate(settings, errors);
        errors.requireNotBlank("serverUrl", settings.serverUrl());
        if (StringUtils.isNotBlank(settings.serverUrl())) {
            errors.checkField(isHttpUrl(settings.serverUrl()), "serverUrl",
                    "Must be an http:// or https:// URL, e.g. https://ntfy.example.com");
        }
        if (StringUtils.isNotBlank(settings.ackTopic())) {
            errors.checkField(TOPIC.matcher(settings.ackTopic().trim()).matches(), "ackTopic",
                    "A topic is 1-64 characters of letters, digits, '-' and '_'");
        }
    }

    private static final Pattern TOPIC = Pattern.compile("[-_A-Za-z0-9]{1,64}");

    private static boolean isHttpUrl(String value) {
        try {
            URI uri = URI.create(value.trim());
            return ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    && StringUtils.isNotBlank(uri.getHost());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @Override
    public Optional<WebUiComponent> getWebUiComponent(ComponentType type) {
        return Optional.of(
                new ExtensionPointResourceForm(
                        AlarmNotificationProfileConfig.RESOURCE_TYPE,
                        "Alarm Notification Profile",
                        TYPE_ID,
                        SchemaUtil.fromType(AlarmNotificationProfileConfig.class),
                        SchemaUtil.fromType(NtfyNotificationProfileResource.class, builder ->
                                SchemaUtil.buildSecretConfigSchema(builder,
                                        SchemaUtil.fromType(NtfyNotificationProfileResource.class), true)
                        )
                )
        );
    }
}
