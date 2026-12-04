package com.kyvislabs.ntfy.gateway.profile;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.kyvislabs.ntfy.common.NtfyMessage;

/** Running ntfy profiles by name, so scripts can publish through a profile's server and credentials. */
public final class NtfyProfiles {
    private static final Map<String, NtfyNotificationProfile> PROFILES = new ConcurrentHashMap<>();

    private NtfyProfiles() {
    }

    static void register(NtfyNotificationProfile profile) {
        PROFILES.put(profile.getName(), profile);
    }

    static void unregister(NtfyNotificationProfile profile) {
        PROFILES.remove(profile.getName(), profile);
    }

    /** @throws IllegalArgumentException if no running ntfy profile has that name */
    public static boolean send(String profileName, NtfyMessage message) {
        NtfyNotificationProfile profile = PROFILES.get(profileName);
        if (profile == null) {
            throw new IllegalArgumentException("No running ntfy notification profile named '" + profileName
                    + "'; running: " + PROFILES.keySet());
        }
        return profile.send(message);
    }
}
