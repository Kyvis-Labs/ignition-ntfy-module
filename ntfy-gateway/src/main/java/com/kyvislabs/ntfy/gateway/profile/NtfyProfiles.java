package com.kyvislabs.ntfy.gateway.profile;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;
import com.kyvislabs.ntfy.common.scripting.AbstractScriptModule.SequenceAction;
import com.kyvislabs.ntfy.common.scripting.NtfyClientImpl;

/** Running ntfy profiles by name, so scripts can publish through a profile's server and credentials. */
public final class NtfyProfiles {
    private static final Map<String, NtfyNotificationProfile> PROFILES = new ConcurrentHashMap<>();

    /** The scripting functions' view of the running profiles. */
    public static final NtfyClientImpl.Profiles SCRIPTING = new NtfyClientImpl.Profiles() {
        @Override
        public NtfyClient.Result publish(String profile, NtfyMessage message) {
            return get(profile).publish(message);
        }

        @Override
        public NtfyClient.Result sequence(String profile, SequenceAction action, String topic, String sequenceId) {
            return get(profile).sequence(action, topic, sequenceId);
        }
    };

    private NtfyProfiles() {
    }

    static void register(NtfyNotificationProfile profile) {
        PROFILES.put(profile.getName(), profile);
    }

    static void unregister(NtfyNotificationProfile profile) {
        PROFILES.remove(profile.getName(), profile);
    }

    /** @throws IllegalArgumentException if no running ntfy profile has that name */
    private static NtfyNotificationProfile get(String profileName) {
        NtfyNotificationProfile profile = PROFILES.get(profileName);
        if (profile == null) {
            throw new IllegalArgumentException("No running ntfy notification profile named '" + profileName
                    + "'; running: " + PROFILES.keySet());
        }
        return profile;
    }
}
