package com.kyvislabs.ntfy.gateway.profile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.inductiveautomation.ignition.common.QualifiedPath;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;
import com.kyvislabs.ntfy.gateway.GatewayHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Signs and verifies the payload of the "Ack Alarm" action button.
 *
 * <p>A token is {@code ntfyack1.<payload>.<mac>}, both parts unpadded base64url. The payload is
 * {@code <expiry epoch s>|<event uuid>,<event uuid>...|<user path>}, signed with HMAC-SHA256. It is self-contained,
 * so any subscriber on this gateway can verify a token minted before a profile edit or a gateway restart. The key is
 * generated once per gateway and kept in the module's local config directory.
 *
 * <p>The payload is signed, not encrypted: whoever can read the user's topic already sees the alarm, and only the
 * gateway can mint a token that will be accepted.
 */
public final class AckTokens {
    private static final String PREFIX = "ntfyack1.";
    private static final String KEY_FILE = "ack-hmac.key";
    private static final String MAC_ALGORITHM = "HmacSHA256";
    private static final Duration TTL = Duration.ofDays(30);

    /** Keeps the action body well under ntfy's 4,096-byte message limit, beyond which it becomes an attachment. */
    public static final int MAX_EVENTS = 50;

    private static final Logger LOG = LoggerFactory.getLogger("Ntfy.AckTokens");
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private static volatile AckTokens instance;

    private final SecretKeySpec key;

    private AckTokens(byte[] key) {
        this.key = new SecretKeySpec(key, MAC_ALGORITHM);
    }

    public static AckTokens get(GatewayContext context) {
        AckTokens result = instance;
        if (result == null) {
            synchronized (AckTokens.class) {
                result = instance;
                if (result == null) {
                    Path dir = context.getSystemManager().getModuleConfigLocalDir(GatewayHook.MODULE_ID);
                    result = new AckTokens(loadOrCreateKey(dir.resolve(KEY_FILE)));
                    instance = result;
                }
            }
        }
        return result;
    }

    /** Forget the cached key; called on module shutdown so a reinstalled module rereads the file. */
    public static void reset() {
        instance = null;
    }

    public record AckToken(List<UUID> events, QualifiedPath user) {
    }

    public String create(Collection<UUID> events, QualifiedPath user) {
        long expiry = Instant.now().plus(TTL).getEpochSecond();
        String ids = events.stream().map(UUID::toString).collect(Collectors.joining(","));
        byte[] payload = (expiry + "|" + ids + "|" + user).getBytes(StandardCharsets.UTF_8);
        return PREFIX + B64.encodeToString(payload) + "." + B64.encodeToString(mac(payload));
    }

    /** Returns the token's events and user if it is ours, intact and unexpired; empty otherwise. */
    public Optional<AckToken> verify(String token) {
        if (token == null || !token.startsWith(PREFIX)) {
            return Optional.empty();
        }
        String[] parts = token.substring(PREFIX.length()).trim().split("\\.");
        if (parts.length != 2) {
            return Optional.empty();
        }
        try {
            byte[] payload = B64D.decode(parts[0]);
            if (!MessageDigest.isEqual(mac(payload), B64D.decode(parts[1]))) {
                LOG.warn("Ignoring an ack with an invalid signature");
                return Optional.empty();
            }
            String[] fields = new String(payload, StandardCharsets.UTF_8).split("\\|", 3);
            if (fields.length != 3) {
                return Optional.empty();
            }
            if (Instant.now().getEpochSecond() > Long.parseLong(fields[0])) {
                LOG.info("Ignoring an expired ack");
                return Optional.empty();
            }
            QualifiedPath user = QualifiedPath.parse(fields[2]);
            List<UUID> events = new ArrayList<>();
            for (String id : fields[1].split(",")) {
                if (!id.isEmpty()) {
                    events.add(UUID.fromString(id));
                }
            }
            return Optional.of(new AckToken(events, user));
        } catch (IllegalArgumentException | IOException e) {
            LOG.warn("Ignoring a malformed ack: {}", e.toString());
            return Optional.empty();
        }
    }

    private byte[] mac(byte[] payload) {
        try {
            Mac mac = Mac.getInstance(MAC_ALGORITHM);
            mac.init(key);
            return mac.doFinal(payload);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static byte[] loadOrCreateKey(Path file) {
        try {
            if (Files.exists(file)) {
                byte[] key = Base64.getDecoder().decode(Files.readString(file, StandardCharsets.US_ASCII).trim());
                if (key.length >= 32) {
                    return key;
                }
                LOG.warn("Ack key {} is too short; generating a new one (outstanding ack buttons stop working)", file);
            }
        } catch (IOException | IllegalArgumentException e) {
            LOG.warn("Ack key {} is unreadable; generating a new one (outstanding ack buttons stop working)", file, e);
        }

        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        try {
            Files.createDirectories(file.getParent());
            Path tmp = Files.createTempFile(file.getParent(), KEY_FILE, ".tmp");
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Windows: the gateway's data directory ACLs apply.
            }
            Files.writeString(tmp, Base64.getEncoder().encodeToString(key), StandardCharsets.US_ASCII);
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            LOG.info("Generated a new ack signing key at {}", file);
        } catch (IOException e) {
            LOG.error("Could not save the ack key to {}; ack buttons will stop working after a restart", file, e);
        }
        return key;
    }
}
