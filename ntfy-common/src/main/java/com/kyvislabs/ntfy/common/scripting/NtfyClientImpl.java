package com.kyvislabs.ntfy.common.scripting;

import com.google.gson.Gson;
import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;
import org.apache.commons.lang3.StringUtils;

/** Gateway-side implementation of system.ntfy, used directly in gateway scope and over RPC from clients. */
public class NtfyClientImpl extends AbstractScriptModule implements NtfyClientScripts {

    /** Publishes through a named, running notification profile. Supplied by the gateway hook. */
    @FunctionalInterface
    public interface ProfileSender {
        boolean send(String profile, NtfyMessage message);
    }

    private static final Gson GSON = new Gson();

    private final NtfyClient client = new NtfyClient();
    private final ProfileSender profileSender;

    public NtfyClientImpl(ProfileSender profileSender) {
        this.profileSender = profileSender;
    }

    @Override
    protected boolean sendImpl(String profile, String serverUrl, String username, String password,
                               NtfyMessage message) {
        if (StringUtils.isNotBlank(profile)) {
            logger.debug("Sending a scripted message to topic '{}' via profile '{}'", message.topic, profile);
            return profileSender.send(profile, message);
        }
        logger.debug("Sending a scripted message to topic '{}' on {}", message.topic, serverUrl);
        return client.send(serverUrl, message, username, password);
    }

    @Override
    public boolean send(String profile, String serverUrl, String username, String password, String messageJson) {
        return sendImpl(profile, serverUrl, username, password, GSON.fromJson(messageJson, NtfyMessage.class));
    }
}
