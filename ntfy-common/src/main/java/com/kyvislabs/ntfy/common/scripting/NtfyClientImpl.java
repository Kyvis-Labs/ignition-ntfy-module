package com.kyvislabs.ntfy.common.scripting;

import com.google.gson.Gson;
import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;
import org.apache.commons.lang3.StringUtils;

/** Gateway-side implementation of system.ntfy, used directly in gateway scope and over RPC from clients. */
public class NtfyClientImpl extends AbstractScriptModule implements NtfyClientScripts {

    /** Publishes, clears and deletes through a named, running notification profile. Supplied by the gateway hook. */
    public interface Profiles {
        /** @throws IllegalArgumentException if no running ntfy profile has that name */
        NtfyClient.Result publish(String profile, NtfyMessage message);

        /** @throws IllegalArgumentException if no running ntfy profile has that name */
        NtfyClient.Result sequence(String profile, SequenceAction action, String topic, String sequenceId);
    }

    private static final Gson GSON = new Gson();

    private final NtfyClient client = new NtfyClient();
    private final Profiles profiles;

    public NtfyClientImpl(Profiles profiles) {
        this.profiles = profiles;
    }

    @Override
    protected NtfyClient.Result publishImpl(String profile, String serverUrl, String username, String password,
                                            NtfyMessage message) {
        if (StringUtils.isNotBlank(profile)) {
            logger.debug("Sending a scripted message to topic '{}' via profile '{}'", message.topic, profile);
            return profiles.publish(profile, message);
        }
        logger.debug("Sending a scripted message to topic '{}' on {}", message.topic, serverUrl);
        return NtfyClient.await(client.publishAsync(serverUrl, message, username, password));
    }

    @Override
    protected NtfyClient.Result sequenceImpl(SequenceAction action, String profile, String serverUrl, String username,
                                             String password, String topic, String sequenceId) {
        if (StringUtils.isNotBlank(profile)) {
            return profiles.sequence(profile, action, topic, sequenceId);
        }
        return NtfyClient.await(action == SequenceAction.DELETE
                ? client.deleteAsync(serverUrl, topic, sequenceId, username, password)
                : client.clearAsync(serverUrl, topic, sequenceId, username, password));
    }

    @Override
    public String publish(String profile, String serverUrl, String username, String password, String messageJson) {
        return RpcJson.toJson(publishImpl(profile, serverUrl, username, password,
                GSON.fromJson(messageJson, NtfyMessage.class)));
    }

    @Override
    public String sequence(String action, String profile, String serverUrl, String username, String password,
                           String topic, String sequenceId) {
        return RpcJson.toJson(sequenceImpl(SequenceAction.valueOf(action), profile, serverUrl, username, password,
                topic, sequenceId));
    }
}
