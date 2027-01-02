// Data sources: live WebSocket stream + PCAP upload/sample fetch,
// with automatic zero-backend Browser Standalone fallback for GitHub Pages.
import { BrowserDemoStream, generateSampleTimeline, parsePcapBuffer } from './browser_engine.js';

const staticPage = typeof location !== 'undefined' &&
  (location.protocol === 'file:' || location.hostname?.endsWith('.github.io') ||
   globalThis.document?.documentElement?.hasAttribute('data-standalone'));
let backendAvailable = staticPage ? false : null; // null = unknown, true = FastAPI backend, false = static browser mode

export function isBrowserStandalone() {
  return backendAvailable === false;
}

export class LiveSource {
  /**
   * handlers: { onHello(info), onPackets(items, dropped), onError(msg), onClose() }
   */
  constructor(handlers) {
    this.h = handlers;
    this.ws = null;
    this.localDemo = null;
  }

  start({ iface, bpf, demo }) {
    if (backendAvailable === false) {
      this.localDemo = new BrowserDemoStream(this.h);
      this.localDemo.start();
      return;
    }
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const params = new URLSearchParams();
    if (demo) params.set('demo', '1');
    if (iface) params.set('iface', iface);
    if (bpf) params.set('bpf', bpf);
    this.ws = new WebSocket(`${proto}://${location.host}/ws/live?${params}`);
    this.ws.onmessage = (e) => {
      let msg;
      try { msg = JSON.parse(e.data); } catch { return; }
      if (msg.type === 'packets') this.h.onPackets(msg.items, msg.dropped ?? 0);
      else if (msg.type === 'hello') this.h.onHello(msg);
      else if (msg.type === 'error') this.h.onError(msg.message);
    };
    this.ws.onerror = () => {
      if (demo && backendAvailable === null) {
        backendAvailable = false;
        this.ws = null;
        this.localDemo = new BrowserDemoStream(this.h);
        this.localDemo.start();
        return;
      }
      this.h.onError('WebSocket error — is the backend still running?');
    };
    this.ws.onclose = () => {
      if (!this.localDemo) this.h.onClose();
    };
  }

  stop() {
    if (this.localDemo) {
      this.localDemo.stop();
      this.localDemo = null;
      return;
    }
    const ws = this.ws;
    if (!ws) return;
    // detach ALL handlers: queued messages must not spawn vehicles after STOP,
    // and closing a still-CONNECTING socket fires a spurious error event
    ws.onmessage = ws.onerror = ws.onclose = null;
    ws.close();
    this.ws = null;
    this.h.onClose();
  }

  setScenario(id) {
    this.localDemo?.setScenario(id);
  }

  setIntensity(mult) {
    this.localDemo?.setIntensity(mult);
  }

  injectIncident(id) {
    this.localDemo?.injectIncident(id);
  }

  get running() {
    return (!!this.localDemo && this.localDemo.running) ||
           (!!this.ws && this.ws.readyState <= WebSocket.OPEN);
  }
}

export async function fetchInterfaces() {
  if (staticPage) return [];
  try {
    const r = await fetch('./api/interfaces');
    const ct = r.headers.get('content-type') || '';
    if (!r.ok || !ct.includes('application/json')) {
      backendAvailable = false;
      return [];
    }
    backendAvailable = true;
    return await r.json();
  } catch {
    backendAvailable = false;
    return [];
  }
}

export async function uploadPcap(file) {
  if (backendAvailable === false) {
    return parsePcapBuffer(await file.arrayBuffer(), file.name);
  }
  let r;
  try {
    const form = new FormData();
    form.append('file', file);
    r = await fetch('./api/pcap', { method: 'POST', body: form });
  } catch {
    backendAvailable = false;
    return parsePcapBuffer(await file.arrayBuffer(), file.name);
  }

  const ct = (r.headers.get('content-type') || '').toLowerCase();
  if (r.status === 413) {
    let message = 'File exceeds upload size limit.';
    if (ct.includes('application/json')) {
      try {
        const body = await r.json();
        if (body?.error) message = body.error;
      } catch {}
    }
    backendAvailable = true;
    throw new Error(message);
  }

  // Static hosts (e.g. GitHub Pages) return 404/405 or HTML instead of JSON.
  if (r.status === 404 || r.status === 405 || !ct.includes('application/json')) {
    backendAvailable = false;
    return parsePcapBuffer(await file.arrayBuffer(), file.name);
  }

  if (r.status >= 500) {
    return parsePcapBuffer(await file.arrayBuffer(), file.name);
  }

  let body;
  try {
    body = await r.json();
  } catch {
    if (r.ok) {
      backendAvailable = false;
      return parsePcapBuffer(await file.arrayBuffer(), file.name);
    }
    throw new Error(`Upload failed (${r.status})`);
  }

  if (!r.ok) {
    backendAvailable = true;
    throw new Error(body?.error ?? `Upload failed (${r.status})`);
  }
  backendAvailable = true;
  return body;
}

export async function fetchSample() {
  if (backendAvailable === false) {
    return generateSampleTimeline();
  }
  try {
    const r = await fetch('./api/sample');
    const ct = r.headers.get('content-type') || '';
    if (!r.ok || !ct.includes('application/json')) {
      backendAvailable = false;
      return generateSampleTimeline();
    }
    return await r.json();
  } catch {
    backendAvailable = false;
    return generateSampleTimeline();
  }
}
