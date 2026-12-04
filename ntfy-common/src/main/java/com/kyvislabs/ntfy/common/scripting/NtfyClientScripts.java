package com.kyvislabs.ntfy.common.scripting;

import com.inductiveautomation.ignition.common.rpc.RpcInterface;
import com.inductiveautomation.ignition.common.rpc.RpcSerializer;
import com.inductiveautomation.ignition.common.rpc.proto.ProtoRpcSerializer;

@RpcInterface(packageId = "ntfy-scripting")
public interface NtfyClientScripts {
    /** messageJson is an {@link com.kyvislabs.ntfy.common.NtfyMessage} serialized with Gson. */
    boolean send(String profile, String serverUrl, String username, String password, String messageJson);

    RpcSerializer SERIALIZER = ProtoRpcSerializer.newBuilder().build();
}
