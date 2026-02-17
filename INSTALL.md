# Installing Sentinel Shield

## From Clawhub (recommended)

```bash
clawhub install sentinel-shield
```

That's it. Clawhub handles the download, placement, and plugin registration automatically.

---

## Manual Install

1. **Copy the skill** into your OpenClaw workspace:

   ```bash
   cp -r sentinel-shield/ ~/.openclaw/workspace/sentinel-shield/
   ```

2. **Register the plugin** in your `openclaw.json`:

   ```json
   {
     "plugins": {
       "entries": {
         "sentinel-shield": {
           "enabled": true,
           "profile": "balanced"
         }
       }
     }
   }
   ```

3. **Restart the gateway:**

   ```bash
   openclaw gateway restart
   ```

---

## Minimal Configuration

```json
{
  "plugins": {
    "entries": {
      "sentinel-shield": {
        "enabled": true,
        "profile": "balanced",
        "killPhrase": "SENTINEL STOP",
        "telegramChatId": "YOUR_CHAT_ID"
      }
    }
  }
}
```

## With Rate Limiting Tuned

```json
{
  "plugins": {
    "entries": {
      "sentinel-shield": {
        "enabled": true,
        "profile": "paranoid",
        "rateLimit": {
          "enabled": true,
          "maxCalls": 30,
          "windowSec": 60
        }
      }
    }
  }
}
```

## Verify Install

After restarting, run `/sentinel status` in any connected channel. You should see:

```
🛡️ Sentinel Shield v0.2.0
Profile: balanced
Status: 🟢 Active
...
```

---

## Uninstall

```bash
clawhub uninstall sentinel-shield
```

Or remove the `sentinel-shield` entry from `plugins.entries` in `openclaw.json` and restart the gateway.
