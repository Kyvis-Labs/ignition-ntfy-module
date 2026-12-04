package com.kyvislabs.ntfy.common.scripting;

import com.inductiveautomation.ignition.common.rpc.RpcInterface;
import com.inductiveautomation.ignition.common.rpc.RpcSerializer;
import com.inductiveautomation.ignition.common.rpc.proto.ProtoRpcSerializer;

/** Client/Designer to gateway calls. Messages and results travel as Gson JSON (see {@link RpcJson}). */
@RpcInterface(packageId = "ntfy-scripting")
public interface NtfyClientScripts {
    /** messageJson is an {@link com.kyvislabs.ntfy.common.NtfyMessage}; returns a {@link RpcJson} result. */
    String publish(String profile, String serverUrl, String username, String password, String messageJson);

    /** action is a {@link AbstractScriptModule.SequenceAction} name; returns a {@link RpcJson} result. */
    String sequence(String action, String profile, String serverUrl, String username, String password, String topic,
                    String sequenceId);

    RpcSerializer SERIALIZER = ProtoRpcSerializer.newBuilder().build();
}
