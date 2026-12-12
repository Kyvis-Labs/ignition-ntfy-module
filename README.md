# ntfy Notification Module

An Ignition module that adds support for sending alarm notifications through a ntfy server. ntfy is a self hosted server for sending push messages.

See [ntfy](https://ntfy.sh) for more details on the service.

Open Source
---------------

The ntfy module is an open source project distributed under the Apache 2.0 license. Please feel free to download the source code and contribute. 

Getting Started
---------------

1. Download the latest version module (.modl) from [releases](https://github.com/Kyvis-Labs/ignition-ntfy-module/releases)
2. Install the module into Ignition 8.3+ (use the `8.1` branch for 8.1)
3. Add a new alarm notification profile in the Gateway configuration section (under Alarming > Notification)
4. Select ntfy Notification
5. Enter your ntfy base URL (see below for more details)
6. If your server requires login, enter credentials under Authentication (see below), and add an `ntfy Topic` contact info to each user
7. Ensure your user is in the on-call roster
8. Use the ntfy profile in your alarm notification pipeline

Upgrading from 8.1: install this module on the 8.3 gateway before restoring the 8.1 backup (or before the in-place upgrade). The ntfy profiles are migrated with their username, password (stored as an encrypted secret) and audit profile. Ack buttons on notifications sent by the 8.1 module stop working after the upgrade.
9. Enjoy!

Authentication
---------------

The profile's Authentication settings are used both to publish notifications and to subscribe to the acknowledgement topic.

* **Username + password:** sent as HTTP Basic auth.
* **Access token:** leave Username blank and put the token (`tk_...`) in Password; it is sent as `Authorization: Bearer`.

A failed publish (wrong credentials, no access to the topic, rate limited) is logged with the server's response and recorded as `FAILURE` in the audit profile.

The profile's status (Gateway > Alarming > Notification, and the gateway health checks) follows the server: every 60 seconds it calls ntfy's `/v1/health` with the profile's credentials, and shows **Errored** with the reason when the server is unreachable or rejects the credentials. The Server URL and Acknowledgement Topic are validated when the profile is saved.

With an audit profile selected, every notification sent and every acknowledgement made through the ntfy `Ack Alarm` button is recorded (`Ntfy message to topic ...`, `Ntfy acknowledgement`).

Acknowledging Alarms
---------------

Set an **Acknowledgement Topic** on the profile to add an `Ack Alarm` button to every notification. Pressing it acknowledges every alarm in that notification (all of them, for a consolidated notification), as the user the notification was sent to.

The phone posts the button without credentials, so on a server with access control the ack topic must be writable by everyone, and readable by the profile's user. Write-only is enough:

```
ntfy access everyone <ack-topic> write-only
ntfy access <gateway-user> <ack-topic> read-only
```

This is safe because each button carries a token signed by the gateway (HMAC-SHA256), naming the alarm events and the user, and valid for 30 days. Anything else posted to the topic is ignored. The signing key is generated on first use and kept in the module's local config directory on the gateway (`ack-hmac.key`), so buttons keep working across profile edits and gateway restarts. Deleting the file invalidates every outstanding button.

The gateway subscribes to the topic continuously. If it was disconnected, it replays the last hour of acks when it reconnects, so an ack pressed during a gateway restart is still applied.

User Contact Info
---------------

The module adds a new contact info type, called `ntfy Topic`. This topic can be unique or shared between users, and is configured in the ntfy server.

Example User Device Name:  ```notifications```

Make sure to set the contact info for each user you want to notify.

Notification Block Properties
---------------

The profile has these properties in the notification block of an alarm notification pipeline:

| Property            | Description                                                                                |
| :-------------------| :------------------------------------------------------------------------------------------|
| `Message`           | The message to send, if no custom alarm message is defined.                                |
| `Throttled Message` | The message to send if throttling is turned.                                               |
| `Title`             | The title of the message in the ntfy app.                                                  |
| `Priority`          | The priority of the message, affects how the message is presented to the user.             |
| `Tags`              | Informative tags or emojis to add to the notification.                                     |
| `Click Action`      | The URL to open when the notification is clicked.                                          |
| `Actions`           | Buttons to add to allow interaction with the notification.                                 |
| `Markdown`          | Render the message as Markdown.                                                            |
| `Attach`            | URL of a file to attach.                                                                   |
| `Attachment Filename` | File name shown for the attachment (only sent together with `Attach`).                   |
| `Icon`              | Adds an icon to the notification. (Android Only)                                           |
| `Also E-mail`       | E-mail address (or `yes` for the publishing user's verified address) to also e-mail the message to. Needs SMTP on the ntfy server. |
| `Also Phone Call`   | Phone number (or `yes`) to also call. Needs Twilio on the ntfy server.                     |
| `Update In Place`   | Default yes. Uses the alarm event's ID as the ntfy sequence ID, so later notifications about the same event (cleared, acknowledged) replace this one instead of stacking. |
| `Clear On Ack`      | Default yes. When the alarm is acknowledged anywhere (the Ack button, Perspective, Vision, a script), the notification is dismissed on every phone it went to. Needs `Update In Place`. |
| `Test Mode`         | Test mode. When true the message is not sent to ntfy but logged in the console.            |

### `Message`
The `Message` property defines the message to send. The message is dynamic using Ignition's Expression language. Defaults to:

```At {eventTime|hh:mm:ss}, alarm "{name}" at "{displayPath}" transitioned to {eventState}.```

### `Throttled Message`
The `Throttled Message` property defines the throttled message to send when consolidation is turned on. The message is dynamic using Ignition's Expression language. Defaults to:

```{alarmEvents.Count} alarm events have occurred.```

### `Title`
The `Title` property defines the title of the message in the ntfy app. The title is optional. If empty, the app's name in ntfy is used. A title over 1 KB is shortened with an ellipsis, since ntfy 2.28 and later reject longer ones. More information can be found [here](https://docs.ntfy.sh/publish/#message-title)

### `Priority`
The `Priority` property defines the priority of the message. On Android, you can set custom notification sounds and vibration patterns on your phone to map to these priorities.  More information can be found [here](https://docs.ntfy.sh/publish/#message-priority)

| Priority                                      | ntfy Priority  | Android Pattern | iPhone Pattern |
| :---------------------------------------------| :----------------| :-- | :-- |
| `Min Priority`                    | `min`              |  `No vibration or sound. The notification will be under the fold in "Other notifications".` | `?` |
| `Low Priority`                    | `low`              |  `No vibration or sound. Notification will not visibly show up until notification drawer is pulled down.` | `?` |
| `Default Priority`                    | `default`              |  `Short default vibration and sound. Default notification behavior.` | `?` |
| `High Priority`                    | `high`              |  `Long vibration burst, default notification sound with a pop-over notification.` | `?` |
| `Max Priority`                    | `max`              |  `Really long vibration bursts, default notification sound with a pop-over notification.` | `?` |

### `Tags`
The `Tags` property adds relevant strings and emojies to the notifications. This is a comman separated listed.  If the tag matches an [emoji shortcode](https://docs.ntfy.sh/emojis/), it will be converted to an emoji and prepended to the title or message.  If the tag does not match, it will be listed below the notification. Tags past 512 bytes in total are dropped, whole, since ntfy 2.28 and later reject longer lists.  More information can be found [here](https://docs.ntfy.sh/publish/#tags-emojis)

#### Example
```+1,no_entry```

### `Click Action`
The `Click Action` defines which URL to open when a notification is clicked.  More information about this functionality can be found [here](https://docs.ntfy.sh/publish/#click-action)

#### Example
```https://www.kyvislabs.com/```

### `Actions`
The `Actions` property adds buttons to notifications, allowing for direct interaction with the notification.  More information about this functionality can be found [here](https://docs.ntfy.sh/publish/#action-buttons)

ntfy shows at most three buttons. When an Acknowledgement Topic is set, the `Ack Alarm` button takes the first slot, so only the first two of your actions are shown.

The short format is `<type>, <label>, <parameters>[, <options>]`, with actions separated by `;`. The types are `view` (open a URL or app), `http` (send a request from the phone), `broadcast` (Android intent) and `copy` (copy a value to the clipboard; ntfy 2.17+ and current apps).

#### Examples
```view, Open Kyvis Labs, https://www.kyvislabs.com, clear=true```

```copy, Copy tag path, [default]Pumps/Pump3/Fault```

### `Attach`
The `Attach` property allows you to send files to your phone as part of the notification.  More information can be found [here](https://docs.ntfy.sh/publish/#attachments)

Currently, only external urls are supported and not files from the local file system

#### Example
```https://www.reddit.com/message/messages```

### `Icon`
The `Icon` property will allow for including an icon that will show beside the notification.  More information can be found [here](https://docs.ntfy.sh/publish/#icons)

### `Test Mode`
The `Test Mode` property defines the whether or not to run in test mode. If false, the message is sent normally. If true, the message will only be logged through the Ignition console.

### `Update In Place` and `Clear On Ack`
Both apply to notifications about a single alarm event; a consolidated (throttled) notification is sent as a new notification each time.

Clear On Ack remembers which topics each event went to, for up to 7 days, in `data/config/local/com.kyvislabs.ntfy/clear-on-ack/` (one file per profile), so it survives a gateway or profile restart. After a restart it checks the remembered events: one acknowledged while the profile was stopped is cleared about 30 seconds after start. A notification is also cleared when its alarm no longer exists five minutes later, for example because the tag was deleted, since it can no longer be acknowledged.

### Delivery and retries
Each of a user's topics is published in parallel. A publish that fails with a network error, HTTP 429 or a 5xx is retried twice, honouring the server's `Retry-After`. Every other failure (bad credentials, no access to the topic) is logged with the server's reason and audited as `FAILURE`.

Scripting
---------------

`system.ntfy.sendMessage`, `publish`, `clearMessage` and `deleteMessage` are available in gateway, Vision client and Designer scope; clients go through the gateway.

```python
# Through a running ntfy notification profile: uses the profile's server URL and credentials.
system.ntfy.sendMessage(profile='ntfy', topic='alerts', message='**Pump 3** tripped', title='Pump 3', markdown=True, priority='high')

# Directly, with a server URL (and optionally username/password, or a token with a blank username).
system.ntfy.sendMessage(serverUrl='https://ntfy.example.com', topic='alerts', message='Hello', password='tk_...')
```

Keyword arguments: `serverUrl`, `topic`, `message`, `title`, `tags`, `priority`, `clickAction`, `attach`, `actions`, `icon`, `username`, `password`, `profile`, `markdown`, `filename`, `email`, `call`, `delay`, `sequenceId`, `file`. The first twelve keep their original positional order. Returns `True` if the server accepted the message.

`file` uploads the attachment itself instead of linking to it with `attach`. Pass bytes, for example from `system.file.readFileAsBytes`, and a `filename`; the phone shows images inline. With a file, `message` is optional (ntfy then says "You received a file: ..."). The ntfy server must have attachments enabled (`attachment-cache-dir` and `base-url`), and it rejects files over its limit, 15 MB by default, with HTTP 413.

```python
snap = system.file.readFileAsBytes('/var/snapshots/door.jpg')
system.ntfy.publish(profile='ntfy', topic='door', title='Doorbell', message='Someone is at the door', file=snap, filename='doorbell.jpg')
```

`delay` accepts a duration (`30m`, `2h`), a time of day (`9am`, `17:30`), a Unix timestamp, a natural phrase (`tomorrow, 8am`) or an RFC 3339 time (`2026-12-24T08:00:00-06:00`). By default ntfy accepts 10 seconds to 3 days ahead. Times of day are read in the time zone of the computer running the script (the gateway, or the Vision client or Designer); ntfy servers older than 2.29 ignore that and use their own time zone, and a delayed message can't also use `email` or `call`.

`publish` takes the same arguments but returns a dict, so a script can update, clear or delete its notification later. `clearMessage` dismisses the notification on every device; `deleteMessage` also removes it from the server's cache. Both need ntfy 2.16 or later and take `topic`, `sequenceId`, and either `profile` or `serverUrl` (plus `username`/`password`).

```python
r = system.ntfy.publish(profile='ntfy', topic='alerts', title='Tank 2', message='Filling')
# {'success': True, 'status': 200, 'id': 'xE73Iyuabi', 'sequenceId': 'xE73Iyuabi', 'error': None}

# Replace it in place, then dismiss it everywhere.
system.ntfy.publish(profile='ntfy', topic='alerts', title='Tank 2', message='Full', sequenceId=r['sequenceId'])
system.ntfy.clearMessage(profile='ntfy', topic='alerts', sequenceId=r['sequenceId'])
```

A failed send returns `success: False` with `error` set; it doesn't raise.

- Naming a profile that isn't running raises a Java `IllegalArgumentException`. Jython's `except Exception` doesn't catch Java exceptions; use `except java.lang.Exception`.
- Write non-ASCII text as unicode literals (`u'über ✓'`). A plain `'...'` literal holds raw bytes in Jython 2.7 and arrives garbled.

Tag Alarm Properties
---------------

The module provides additional alarm properties on each alarm.  They allow per alarm customization of the message.  If a property is set, it overrides the notification block setting.  The property value is dynamic using Ignition's Expression language.

| Property           | Description                                                                                                                        |
| :------------------| :----------------------------------------------------------------------------------------------------------------------------------|
| Custom Title       | If specified, will be used for the ntfy message title. If blank, the title defined in the notification block will be used.       |
| Custom Message     | If specified, will be used for the ntfy message body. If blank, the message defined in the notification block will be used.      |
| Custom Priority    | If specified, will be used for the ntfy message priority. If blank, the priority defined in the notification block will be used. |
| Custom Tags        | If specified, will be used for the ntfy message tags. If blank, the tags defined in the notification block will be used. |
| Custom Click Action | If specified, overrides the block's Click Action. |
| Custom Attach Link | If specified, overrides the block's Attach. |
| Custom Actions     | If specified, overrides the block's Actions. |
| Custom Icon        | If specified, overrides the block's Icon. |