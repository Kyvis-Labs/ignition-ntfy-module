package com.kyvislabs.ntfy.client;

import com.google.gson.Gson;
import com.inductiveautomation.ignition.client.gateway_interface.GatewayConnection;
import com.kyvislabs.ntfy.common.NtfyClient;
import com.kyvislabs.ntfy.common.NtfyMessage;
import com.kyvislabs.ntfy.common.scripting.RpcJson;
import com.kyvislabs.ntfy.common.scripting.AbstractScriptModule;
import com.kyvislabs.ntfy.common.scripting.NtfyClientScripts;

/** Client and Designer scope: everything is published by the gateway, over RPC. */
public class ClientScriptModule extends AbstractScriptModule {

    private static final Gson GSON = new Gson();

    private static final NtfyClientScripts RPC = GatewayConnection.getRpcInterface(
            NtfyClientScripts.SERIALIZER,
            "com.kyvislabs.ntfy",
            NtfyClientScripts.class
    );

    @Override
    protected NtfyClient.Result publishImpl(String profile, String serverUrl, String username, String password,
                                            NtfyMessage message) {
        return RpcJson.fromJson(RPC.publish(profile, serverUrl, username, password, GSON.toJson(message)));
    }

    @Override
    protected NtfyClient.Result sequenceImpl(SequenceAction action, String profile, String serverUrl,
                                             String username, String password, String topic, String sequenceId) {
        return RpcJson.fromJson(RPC.sequence(action.name(), profile, serverUrl, username, password, topic,
                sequenceId));
    }
}
