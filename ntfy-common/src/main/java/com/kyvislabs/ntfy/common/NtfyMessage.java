package com.kyvislabs.ntfy.common;

/**
 * One ntfy publish. Every field is optional except the topic; blank fields are not sent. Strings are taken as
 * typed: priority accepts ntfy's names (min..max) or numbers, tags a comma-separated list, actions the short
 * header format.
 */
public class NtfyMessage {
    public String topic;
    public String message;
    public String title;
    public String tags;
    public String priority;
    public String click;
    public String attach;
    public String filename;
    /**
     * A file to upload as the attachment (PUT body). The server must have attachments enabled (attachment-cache-dir
     * and base-url); its size limit defaults to 15 MB. Transient: RPC carries it separately, as base64.
     */
    public transient byte[] file;
    public String actions;
    public String icon;
    public boolean markdown;
    /** E-mail address, or "yes" for the publishing user's verified address. Needs SMTP on the server. */
    public String email;
    /** Phone number, or "yes" for the publishing user's verified number. Needs Twilio on the server. */
    public String call;
    /** Delayed delivery: a duration ("30m"), a time ("9am"), a Unix timestamp or RFC 3339. */
    public String delay;
    /**
     * IANA zone name ("America/Denver") for reading a natural-language delay such as "9am"; sent only with a delay.
     * Blank means this JVM's zone. Needs ntfy 2.29 or later; older servers ignore it and use their own zone.
     */
    public String timezone;
    /**
     * Messages with the same sequence ID on a topic update one notification in place, and
     * {@link NtfyClient#clearAsync} can dismiss it. [-_A-Za-z0-9]{1,64}.
     */
    public String sequenceId;
    /** null = server default; false sends Cache: no. */
    public Boolean cache;
    /** null = server default; false sends Firebase: no. */
    public Boolean firebase;

    public NtfyMessage() {
    }

    public NtfyMessage(String topic, String message) {
        this.topic = topic;
        this.message = message;
    }

    /** A shallow copy, so one evaluated message can be sent to several topics. */
    public NtfyMessage withTopic(String newTopic) {
        NtfyMessage m = new NtfyMessage(newTopic, message);
        m.title = title;
        m.tags = tags;
        m.priority = priority;
        m.click = click;
        m.attach = attach;
        m.filename = filename;
        m.file = file;
        m.actions = actions;
        m.icon = icon;
        m.markdown = markdown;
        m.email = email;
        m.call = call;
        m.delay = delay;
        m.timezone = timezone;
        m.sequenceId = sequenceId;
        m.cache = cache;
        m.firebase = firebase;
        return m;
    }
}
