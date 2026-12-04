package com.kyvislabs.ntfy.common.scripting;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.kyvislabs.ntfy.common.NtfyClient;

/** Result encoding for RPC. Explicit, because the gateway's Gson 2.8.9 cannot construct records. */
public final class RpcJson {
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

    private static String string(JsonObject o, String name) {
        JsonElement e = o.get(name);
        return e == null || e.isJsonNull() ? null : e.getAsString();
    }
}
