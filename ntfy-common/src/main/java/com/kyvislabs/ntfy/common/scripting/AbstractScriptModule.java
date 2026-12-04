package com.kyvislabs.ntfy.common.scripting;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.python.core.PyObject;

import com.inductiveautomation.ignition.common.BundleUtil;
import com.inductiveautomation.ignition.common.script.PyArgParser;
import com.inductiveautomation.ignition.common.script.builtin.KeywordArgs;
import com.inductiveautomation.ignition.common.script.hints.JythonElement;
import com.kyvislabs.ntfy.common.NtfyMessage;

public abstract class AbstractScriptModule {
    static {
        BundleUtil.get().addBundle(
            AbstractScriptModule.class.getSimpleName(),
            AbstractScriptModule.class.getClassLoader(),
            AbstractScriptModule.class.getName().replace('.', '/')
        );
    }

    /** Positional order is the original twelve, so existing positional calls keep working; new ones go last. */
    private static final String[] NAMES = {"serverUrl", "topic", "message", "title", "tags", "priority",
            "clickAction", "attach", "actions", "icon", "username", "password",
            "profile", "markdown", "filename", "email", "call", "delay", "sequenceId"};
    private static final Class<?>[] TYPES = {String.class, String.class, String.class, String.class, String.class,
            String.class, String.class, String.class, String.class, String.class, String.class, String.class,
            String.class, Boolean.class, String.class, String.class, String.class, String.class, String.class};

    public Logger logger = LoggerFactory.getLogger("ntfy.scripting.client");

    @KeywordArgs(
        names = {"serverUrl", "topic", "message", "title", "tags", "priority", "clickAction", "attach", "actions",
                "icon", "username", "password", "profile", "markdown", "filename", "email", "call", "delay",
                "sequenceId"},
        types = {String.class, String.class, String.class, String.class, String.class, String.class, String.class,
                String.class, String.class, String.class, String.class, String.class, String.class, Boolean.class,
                String.class, String.class, String.class, String.class, String.class}
    )
    @JythonElement(docBundlePrefix = "AbstractScriptModule")
    public boolean sendMessage(PyObject[] pyArgs, String[] keywords) throws Exception {
        PyArgParser args = PyArgParser.parseArgs(pyArgs, keywords, NAMES, TYPES, "sendMessage");

        String profile = args.getString("profile").orElse("");
        String serverUrl = args.getString("serverUrl").orElse("");
        if (StringUtils.isBlank(profile) && StringUtils.isBlank(serverUrl)) {
            throw new IllegalArgumentException("sendMessage needs either profile or serverUrl");
        }

        NtfyMessage m = new NtfyMessage(args.requireString("topic"), args.requireString("message"));
        m.title = args.getString("title").orElse("");
        m.tags = args.getString("tags").orElse("");
        m.priority = args.getString("priority").orElse("");
        m.click = args.getString("clickAction").orElse("");
        m.attach = args.getString("attach").orElse("");
        m.actions = args.getString("actions").orElse("");
        m.icon = args.getString("icon").orElse("");
        m.markdown = args.getBoolean("markdown").orElse(false);
        m.filename = args.getString("filename").orElse("");
        m.email = args.getString("email").orElse("");
        m.call = args.getString("call").orElse("");
        m.delay = args.getString("delay").orElse("");
        m.sequenceId = args.getString("sequenceId").orElse("");

        return sendImpl(profile, serverUrl, args.getString("username").orElse(""),
                args.getString("password").orElse(""), m);
    }

    public boolean sendMessage(String serverUrl, String topic, String message, String title, String tags,
            String priority, String clickAction, String attach, String actions, String icon, String username,
            String password) {
        NtfyMessage m = new NtfyMessage(topic, message);
        m.title = title;
        m.tags = tags;
        m.priority = priority;
        m.click = clickAction;
        m.attach = attach;
        m.actions = actions;
        m.icon = icon;
        return sendImpl("", serverUrl, username, password, m);
    }

    /**
     * With a profile, the gateway publishes through that running ntfy notification profile (its server URL and
     * credentials; serverUrl/username/password are ignored). Otherwise it publishes to serverUrl directly.
     */
    protected abstract boolean sendImpl(String profile, String serverUrl, String username, String password,
                                        NtfyMessage message);
}
