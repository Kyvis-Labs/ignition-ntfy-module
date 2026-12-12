package com.kyvislabs.ntfy.common.scripting;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.nio.charset.StandardCharsets;

import org.python.core.Py;
import org.python.core.PyByteArray;
import org.python.core.PyDictionary;
import org.python.core.PyObject;
import org.python.core.PyString;
import org.python.core.PyUnicode;

import com.inductiveautomation.ignition.common.BundleUtil;
import com.inductiveautomation.ignition.common.script.PyArgParser;
import com.inductiveautomation.ignition.common.script.builtin.KeywordArgs;
import com.inductiveautomation.ignition.common.script.hints.JythonElement;
import com.kyvislabs.ntfy.common.NtfyClient;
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
            "profile", "markdown", "filename", "email", "call", "delay", "sequenceId", "file"};
    private static final Class<?>[] TYPES = {String.class, String.class, String.class, String.class, String.class,
            String.class, String.class, String.class, String.class, String.class, String.class, String.class,
            String.class, Boolean.class, String.class, String.class, String.class, String.class, String.class,
            Object.class};

    public Logger logger = LoggerFactory.getLogger("ntfy.scripting.client");

    @KeywordArgs(
        names = {"serverUrl", "topic", "message", "title", "tags", "priority", "clickAction", "attach", "actions",
                "icon", "username", "password", "profile", "markdown", "filename", "email", "call", "delay",
                "sequenceId", "file"},
        types = {String.class, String.class, String.class, String.class, String.class, String.class, String.class,
                String.class, String.class, String.class, String.class, String.class, String.class, Boolean.class,
                String.class, String.class, String.class, String.class, String.class, Object.class}
    )
    @JythonElement(docBundlePrefix = "AbstractScriptModule")
    public boolean sendMessage(PyObject[] pyArgs, String[] keywords) throws Exception {
        PyArgParser args = PyArgParser.parseArgs(pyArgs, keywords, NAMES, TYPES, "sendMessage");
        return publishImpl(requireTarget(args, "sendMessage"), args.getString("serverUrl").orElse(""),
                args.getString("username").orElse(""), args.getString("password").orElse(""),
                message(args)).success();
    }

    @KeywordArgs(
        names = {"serverUrl", "topic", "message", "title", "tags", "priority", "clickAction", "attach", "actions",
                "icon", "username", "password", "profile", "markdown", "filename", "email", "call", "delay",
                "sequenceId", "file"},
        types = {String.class, String.class, String.class, String.class, String.class, String.class, String.class,
                String.class, String.class, String.class, String.class, String.class, String.class, Boolean.class,
                String.class, String.class, String.class, String.class, String.class, Object.class}
    )
    @JythonElement(docBundlePrefix = "AbstractScriptModule")
    public PyDictionary publish(PyObject[] pyArgs, String[] keywords) throws Exception {
        PyArgParser args = PyArgParser.parseArgs(pyArgs, keywords, NAMES, TYPES, "publish");
        return toDict(publishImpl(requireTarget(args, "publish"), args.getString("serverUrl").orElse(""),
                args.getString("username").orElse(""), args.getString("password").orElse(""), message(args)));
    }

    @KeywordArgs(names = {"topic", "sequenceId", "profile", "serverUrl", "username", "password"},
            types = {String.class, String.class, String.class, String.class, String.class, String.class})
    @JythonElement(docBundlePrefix = "AbstractScriptModule")
    public boolean clearMessage(PyObject[] pyArgs, String[] keywords) throws Exception {
        return sequence(SequenceAction.CLEAR, pyArgs, keywords, "clearMessage");
    }

    @KeywordArgs(names = {"topic", "sequenceId", "profile", "serverUrl", "username", "password"},
            types = {String.class, String.class, String.class, String.class, String.class, String.class})
    @JythonElement(docBundlePrefix = "AbstractScriptModule")
    public boolean deleteMessage(PyObject[] pyArgs, String[] keywords) throws Exception {
        return sequence(SequenceAction.DELETE, pyArgs, keywords, "deleteMessage");
    }

    private static final String[] SEQ_NAMES = {"topic", "sequenceId", "profile", "serverUrl", "username", "password"};
    private static final Class<?>[] SEQ_TYPES = {String.class, String.class, String.class, String.class,
            String.class, String.class};

    private boolean sequence(SequenceAction action, PyObject[] pyArgs, String[] keywords, String function) {
        PyArgParser args = PyArgParser.parseArgs(pyArgs, keywords, SEQ_NAMES, SEQ_TYPES, function);
        return sequenceImpl(action, requireTarget(args, function), args.getString("serverUrl").orElse(""),
                args.getString("username").orElse(""), args.getString("password").orElse(""),
                args.requireString("topic"), args.requireString("sequenceId")).success();
    }

    /** Returns the profile name (possibly blank); throws when neither a profile nor a server URL is given. */
    private static String requireTarget(PyArgParser args, String function) {
        String profile = args.getString("profile").orElse("");
        if (StringUtils.isBlank(profile) && StringUtils.isBlank(args.getString("serverUrl").orElse(""))) {
            throw new IllegalArgumentException(function + " needs either profile or serverUrl");
        }
        return profile;
    }

    private static NtfyMessage message(PyArgParser args) {
        byte[] file = args.getPyObject("file").map(AbstractScriptModule::bytes).orElse(null);
        // With a file the message is optional: ntfy then says "You received a file: <name>".
        NtfyMessage m = new NtfyMessage(args.requireString("topic"),
                file == null ? args.requireString("message") : args.getString("message").orElse(""));
        m.file = file;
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
        if (StringUtils.isNotBlank(m.delay)) {
            // Taken where the script runs, before any RPC: "9am" in a Vision client means that client's 9am.
            m.timezone = NtfyClient.defaultTimezone();
        }
        m.sequenceId = args.getString("sequenceId").orElse("");
        return m;
    }

    /** Bytes from system.file.readFileAsBytes (a Java byte[]), a bytearray, or a byte str; never unicode. */
    static byte[] bytes(PyObject o) {
        if (o == null || o == Py.None) {
            return null;
        }
        if (o instanceof PyUnicode) {
            throw Py.TypeError("file must be bytes (e.g. system.file.readFileAsBytes), not unicode");
        }
        if (o instanceof PyString s) {
            return s.toBytes();
        }
        if (o instanceof PyByteArray b) {
            return b.asString().getBytes(StandardCharsets.ISO_8859_1);
        }
        Object j = o.__tojava__(byte[].class);
        if (j instanceof byte[] b) {
            return b;
        }
        throw Py.TypeError("file must be bytes (e.g. system.file.readFileAsBytes), not " + o.getType().getName());
    }

    private static PyDictionary toDict(NtfyClient.Result r) {
        PyDictionary d = new PyDictionary();
        d.__setitem__(Py.newString("success"), Py.newBoolean(r.success()));
        d.__setitem__(Py.newString("status"), Py.newInteger(r.status()));
        d.__setitem__(Py.newString("id"), r.id() == null ? Py.None : Py.newUnicode(r.id()));
        d.__setitem__(Py.newString("sequenceId"), r.sequenceId() == null ? Py.None : Py.newUnicode(r.sequenceId()));
        d.__setitem__(Py.newString("error"), r.error() == null ? Py.None : Py.newUnicode(r.error()));
        return d;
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
        return publishImpl("", serverUrl, username, password, m).success();
    }

    public enum SequenceAction { CLEAR, DELETE }

    /**
     * With a profile, the gateway publishes through that running ntfy notification profile (its server URL and
     * credentials; serverUrl/username/password are ignored). Otherwise it publishes to serverUrl directly.
     */
    protected abstract NtfyClient.Result publishImpl(String profile, String serverUrl, String username,
                                                     String password, NtfyMessage message);

    /** Clears or deletes the notification with this sequence ID; profile/serverUrl as for {@link #publishImpl}. */
    protected abstract NtfyClient.Result sequenceImpl(SequenceAction action, String profile, String serverUrl,
                                                      String username, String password, String topic,
                                                      String sequenceId);
}
