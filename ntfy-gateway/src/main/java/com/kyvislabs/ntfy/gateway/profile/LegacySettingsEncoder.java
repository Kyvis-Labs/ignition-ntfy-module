package com.kyvislabs.ntfy.gateway.profile;

import com.inductiveautomation.ignition.common.gson.JsonElement;
import com.inductiveautomation.ignition.common.gson.JsonNull;
import com.inductiveautomation.ignition.common.gson.JsonObject;
import com.inductiveautomation.ignition.gateway.config.migration.DefaultRecordEncodingDelegate;
import com.inductiveautomation.ignition.gateway.config.migration.RecordEncodingContext;
import com.inductiveautomation.ignition.gateway.config.migration.RecordEncodingDelegate;
import com.inductiveautomation.ignition.gateway.secrets.Plaintext;
import com.inductiveautomation.ignition.gateway.secrets.SecretConfig;
import org.apache.commons.lang3.StringUtils;

/**
 * Converts an 8.1 settings record into the 8.3 {@link NtfyNotificationProfileResource} JSON.
 *
 * <p>The default encoder copies fields by name, which breaks two of them: the 8.1 password is a plain string column
 * but 8.3 expects a {@link SecretConfig} (a bare string makes the whole profile fail to load), and the audit profile
 * reference comes out as {@code auditProfile} instead of {@code auditProfileName}, so it is silently dropped.
 */
public class LegacySettingsEncoder implements RecordEncodingDelegate {

    @SuppressWarnings("deprecation")
    private final DefaultRecordEncodingDelegate defaults = DefaultRecordEncodingDelegate.newBuilder()
            .ignoreField(NtfyNotificationProfileSettings.Password, NtfyNotificationProfileSettings.Profile,
                    NtfyNotificationProfileSettings.ProfileId)
            .withCustomFieldName(NtfyNotificationProfileSettings.AuditProfile, "auditProfileName")
            .build();

    @SuppressWarnings("deprecation")
    @Override
    public JsonElement encodeRecord(RecordEncodingContext context) {
        JsonObject json = defaults.encodeRecord(context).getAsJsonObject();
        String password = context.getPersistentRecord().getString(NtfyNotificationProfileSettings.Password);
        if (StringUtils.isEmpty(password)) {
            json.add("password", JsonNull.INSTANCE);
        } else {
            try (Plaintext plaintext = Plaintext.fromString(password)) {
                JsonElement ciphertext = context.getMigrationContext().getSystemEncryptionService()
                        .encryptToJson(plaintext);
                json.add("password", SecretConfig.embedded(ciphertext).toJsonTree());
            } catch (Exception e) {
                throw new IllegalStateException("Unable to encrypt the ntfy profile password during migration", e);
            }
        }
        return json;
    }
}
