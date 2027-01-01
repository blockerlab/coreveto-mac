// SPDX-License-Identifier: Apache-2.0
// Optional Native Messaging bridge (`com.blockerlab.coreguard`) for macOS/Windows.
// Uses optional_permissions: ["nativeMessaging"] so existing published CoreVeto users
// never face a permission-escalation re-consent prompt on auto-update, and Android
// builds (Edge Android / Firefox Android) stay cleanly in Standalone Mode.

export const NATIVE_HOST_NAME = "com.blockerlab.coreguard";
export const HEARTBEAT_INTERVAL_MS = 5000;
export const MAX_FRAME_BYTES = 262144; // 256 KB safe ceiling under Chromium's 1 MB cap

let rpcCounter = 0;
function makeRpcId() {
  rpcCounter = (rpcCounter + 1) % 10000000;
  return `rpc-${Date.now().toString(36)}-${rpcCounter.toString(36)}`;
}

export class NativeMessagingBridge {
  constructor(options = {}) {
    this.runtime = options.runtime || (typeof chrome !== "undefined" ? chrome.runtime : null);
    this.permissions = options.permissions || (typeof chrome !== "undefined" ? chrome.permissions : null);
    this.hostName = options.hostName || NATIVE_HOST_NAME;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs || HEARTBEAT_INTERVAL_MS;
    this.extensionVersion = options.extensionVersion || "1.10.0";
    this.onPolicyPull = options.onPolicyPull || null;
    this.getTelemetry = options.getTelemetry || (() => ({}));
    this.onStatusChange = options.onStatusChange || null;

    this.port = null;
    this.heartbeatTimer = null;
    this.reconnectTimer = null;
    this.reconnectAttempt = 0;
    this.startedAt = Date.now();

    this.state = {
      mode: "standalone", // "daemon" | "standalone"
      connected: false,
      permissionGranted: false,
      hostVersion: null,
      lastHeartbeatAt: null,
      lastSyncAt: null,
      lastError: null,
      tamperStatus: "unknown"
    };
  }

  getStatus() {
    return { ...this.state };
  }

  _updateState(patch) {
    this.state = { ...this.state, ...patch };
    if (this.onStatusChange) {
      try {
        this.onStatusChange(this.getStatus());
      } catch {
        // Ignore observer errors
      }
    }
  }

  isSupported() {
    return Boolean(
      this.runtime &&
        (typeof this.runtime.sendNativeMessage === "function" ||
          typeof this.runtime.connectNative === "function")
    );
  }

  async hasPermission() {
    if (!this.permissions || typeof this.permissions.contains !== "function") {
      return this.isSupported();
    }
    return new Promise((resolve) => {
      try {
        const res = this.permissions.contains({ permissions: ["nativeMessaging"] }, (granted) => {
          resolve(Boolean(granted));
        });
        if (res && typeof res.then === "function") {
          res.then((g) => resolve(Boolean(g))).catch(() => resolve(false));
        }
      } catch {
        resolve(false);
      }
    });
  }

  _sendOneShot(op, payload = {}) {
    return new Promise((resolve) => {
      if (!this.runtime || typeof this.runtime.sendNativeMessage !== "function") {
        resolve({ ok: false, errorCode: "ERR_UNSUPPORTED", error: "Native Messaging unavailable." });
        return;
      }
      const message = { v: 1, id: makeRpcId(), op, ts: Date.now(), payload };
      try {
        if (JSON.stringify(message).length > MAX_FRAME_BYTES) {
          resolve({ ok: false, errorCode: "ERR_FRAME_TOO_LARGE", error: "Payload exceeds 256 KB cap." });
          return;
        }
        let settled = false;
        const done = (resp) => {
          if (settled) return;
          settled = true;
          resolve(resp || { ok: false, errorCode: "ERR_EMPTY_RESPONSE", error: "Empty response." });
        };
        const maybePromise = this.runtime.sendNativeMessage(this.hostName, message, (resp) => {
          const err = this.runtime.lastError;
          if (err) {
            done({ ok: false, errorCode: "ERR_HOST_UNAVAILABLE", error: err.message || String(err) });
          } else {
            done(resp);
          }
        });
        if (maybePromise && typeof maybePromise.then === "function") {
          maybePromise.then(done).catch((err) => {
            done({ ok: false, errorCode: "ERR_HOST_UNAVAILABLE", error: err?.message || String(err) });
          });
        }
      } catch (err) {
        resolve({ ok: false, errorCode: "ERR_HOST_UNAVAILABLE", error: err?.message || String(err) });
      }
    });
  }

  async probeAndConnect() {
    const granted = await this.hasPermission();
    this._updateState({ permissionGranted: granted });
    if (!granted || !this.isSupported()) {
      this._updateState({
        mode: "standalone",
        connected: false,
        lastError: granted ? "Native Messaging unavailable." : "Optional desktop permission not enabled."
      });
      return false;
    }

    const hello = await this._sendOneShot("hello", {
      extensionId: this.runtime?.id || "unknown",
      extensionVersion: this.extensionVersion,
      protocolVersion: 1
    });

    if (!hello || !hello.ok) {
      this._updateState({
        mode: "standalone",
        connected: false,
        hostVersion: null,
        lastError: hello?.error || "Daemon host not installed."
      });
      this._scheduleReconnect();
      return false;
    }

    this.reconnectAttempt = 0;
    this._updateState({
      mode: "daemon",
      connected: true,
      hostVersion: hello.result?.hostVersion || null,
      lastError: null,
      tamperStatus: hello.result?.tamperStatus || "ok"
    });
    this.openHeartbeatPort();
    this.startHeartbeat();
    return true;
  }

  openHeartbeatPort() {
    if (this.port || !this.runtime || typeof this.runtime.connectNative !== "function") return;
    try {
      const port = this.runtime.connectNative(this.hostName);
      this.port = port;
      if (port.onMessage?.addListener) {
        port.onMessage.addListener((msg) => this._handleHostMessage(msg));
      }
      if (port.onDisconnect?.addListener) {
        port.onDisconnect.addListener(() => {
          const err = this.runtime?.lastError?.message || null;
          this.port = null;
          this.stopHeartbeat();
          this._updateState({
            mode: "standalone",
            connected: false,
            lastError: err || "Native host disconnected."
          });
          this._scheduleReconnect();
        });
      }
    } catch (err) {
      this.port = null;
      this._updateState({
        mode: "standalone",
        connected: false,
        lastError: err?.message || String(err)
      });
    }
  }

  async _handleHostMessage(msg) {
    if (!msg || typeof msg !== "object") return;
    if (msg.op === "heartbeat.ack" || msg.result?.heartbeatAck) {
      const res = msg.result || msg;
      this._updateState({
        mode: "daemon",
        connected: true,
        lastHeartbeatAt: Date.now(),
        tamperStatus: res.tamperStatus || "ok",
        lastError: null
      });
      const localRevision = Number(this.getTelemetry()?.revision) || 0;
      if (typeof res.policyRevision === "number" && res.policyRevision > localRevision) {
        await this.pullRules();
      }
    } else if (msg.op === "policy.updated" && msg.payload && this.onPolicyPull) {
      await this.onPolicyPull(msg.payload);
    }
  }

  async sendHeartbeat() {
    const telemetry = this.getTelemetry() || {};
    const msg = {
      v: 1,
      id: makeRpcId(),
      op: "heartbeat.ping",
      ts: Date.now(),
      payload: {
        extensionId: this.runtime?.id || "unknown",
        extensionVersion: this.extensionVersion,
        revision: telemetry.revision ?? 0,
        policyDigest: telemetry.policyDigest || "",
        dnrRuleCount: telemetry.dnrRuleCount ?? 0,
        incognitoAllowed: Boolean(telemetry.incognitoAllowed),
        uptimeSec: Math.floor((Date.now() - this.startedAt) / 1000)
      }
    };

    if (this.port && typeof this.port.postMessage === "function") {
      try {
        this.port.postMessage(msg);
        return true;
      } catch {
        this.port = null;
      }
    }

    const resp = await this._sendOneShot("heartbeat.ping", msg.payload);
    if (resp && resp.ok) {
      await this._handleHostMessage({ op: "heartbeat.ack", result: resp.result || {} });
      return true;
    }

    this._updateState({
      mode: "standalone",
      connected: false,
      lastError: resp?.error || "Heartbeat failed."
    });
    this.stopHeartbeat();
    this._scheduleReconnect();
    return false;
  }

  startHeartbeat() {
    this.stopHeartbeat();
    this.sendHeartbeat();
    if (typeof setInterval === "function") {
      this.heartbeatTimer = setInterval(() => this.sendHeartbeat(), this.heartbeatIntervalMs);
    }
  }

  stopHeartbeat() {
    if (this.heartbeatTimer !== null) {
      if (typeof clearInterval === "function") clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  _scheduleReconnect() {
    if (this.reconnectTimer !== null || typeof setTimeout !== "function") return;
    const delayMs = Math.min(300000, 15000 * Math.pow(2, this.reconnectAttempt));
    this.reconnectAttempt = Math.min(this.reconnectAttempt + 1, 6);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.probeAndConnect();
    }, delayMs);
  }

  async syncRules(policy) {
    if (!this.isSupported() || this.state.mode !== "daemon") return { ok: false, skipped: true };
    const resp = await this._sendOneShot("rules.sync", {
      revision: policy.revision || 0,
      digestSha256: policy.digestSha256 || "",
      safeSearch: Boolean(policy.safeSearch),
      youtubeRestrictedMode: policy.youtubeRestrictedMode || "off",
      distractionPresets: policy.distractionPresets || [],
      localBlockedHosts: policy.localBlockedHosts || [],
      mediaRules: policy.mediaRules || [],
      scopedRules: policy.scopedRules || []
    });
    if (resp && resp.ok) {
      this._updateState({ lastSyncAt: Date.now(), lastError: null });
    }
    return resp;
  }

  async pullRules() {
    if (!this.isSupported()) return { ok: false, skipped: true };
    const resp = await this._sendOneShot("rules.pull", {});
    if (resp && resp.ok && resp.result?.policy && this.onPolicyPull) {
      await this.onPolicyPull(resp.result.policy);
      this._updateState({ lastSyncAt: Date.now(), lastError: null });
    }
    return resp;
  }

  async syncPickerSelector({ host, selector, note }) {
    if (!this.isSupported() || this.state.mode !== "daemon") return { ok: false, skipped: true };
    return this._sendOneShot("selectors.add", { host, selector, note: note || "" });
  }

  async reportBorderlineAllow({ url, source = "speed_bump", ttlSec = 600 }) {
    if (!this.isSupported() || this.state.mode !== "daemon" || !url) return { ok: false, skipped: true };
    try {
      return await this._sendOneShot("brain.borderline_allow", {
        url: String(url),
        source: String(source),
        ttlSec: Math.max(30, Math.min(600, Number(ttlSec) || 600))
      });
    } catch {
      return { ok: false };
    }
  }

  async reportBlockEvent({ action = "keyword-redirect", reason, url = "", layer = null, matched = null, mlProbability = null, signals = [] }) {
    if (!this.isSupported() || this.state.mode !== "daemon" || !reason) return { ok: false, skipped: true };
    try {
      const payload = {
        action: String(action || "keyword-redirect").slice(0, 64),
        reason: String(reason).slice(0, 240),
        url: String(url || "").slice(0, 512)
      };
      if (layer) payload.layer = String(layer).slice(0, 64);
      if (matched) payload.matched = String(matched).slice(0, 120);
      if (typeof mlProbability === "number" && Number.isFinite(mlProbability)) {
        payload.mlProbability = mlProbability;
      }
      if (Array.isArray(signals) && signals.length > 0) {
        payload.signals = signals.slice(0, 6).map((s) => String(s).slice(0, 80));
      }
      return await this._sendOneShot("events.report", payload);
    } catch {
      return { ok: false };
    }
  }

  dispose() {
    this.stopHeartbeat();
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.port && typeof this.port.disconnect === "function") {
      try {
        this.port.disconnect();
      } catch {
        // Ignore
      }
      this.port = null;
    }
  }
}
