package com.kyvislabs.ntfy.common.scripting;

import java.util.Base64;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;

/**
 * Message and result encoding for RPC. Results are explicit, because the gateway's Gson 2.8.9 cannot construct
 * records; a message's file goes as base64 (Gson would write a byte[] as an array of numbers).
 */
public final class RpcJson {
    private static final Gson GSON = new Gson();
    private RpcJson() {
    }

    static String toJson(NtfyClient.Result r) {
        JsonObject o = new JsonObject();
        o.addProperty("success", r.success());
        o.addProperty("status", r.status());
        o.addProperty("error", r.error());
        o.addProperty("id", r.id());
        o.addProperty("sequenceId", r.sequenceId());
        return o.toString();
    }

    public static NtfyClient.Result fromJson(String json) {
        JsonObject o = JsonParser.parseString(json).getAsJsonObject();
        return new NtfyClient.Result(o.get("success").getAsBoolean(), o.get("status").getAsInt(),
                string(o, "error"), string(o, "id"), string(o, "sequenceId"));
    }

    public static String toJson(NtfyMessage m) {
        JsonObject o = GSON.toJsonTree(m).getAsJsonObject();
        if (m.file != null) {
            o.addProperty("file", Base64.getEncoder().encodeToString(m.file));
        }
        return o.toString();
    }

    static NtfyMessage messageFromJson(String json) {
        JsonObject o = JsonParser.parseString(json).getAsJsonObject();
        String file = string(o, "file");
        o.remove("file");
        NtfyMessage m = GSON.fromJson(o, NtfyMessage.class);
        m.file = file == null ? null : Base64.getDecoder().decode(file);
        return m;
    }

    private static String string(JsonObject o, String name) {
        JsonElement e = o.get(name);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }
}
