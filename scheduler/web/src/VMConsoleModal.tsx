import { Show, createSignal, onSettled } from "solid-js";
import { listen } from "./ui";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import type { VMItem } from "./api";
import { at } from "./machine";

interface VMConsoleModalProps {
  vm: VMItem;
  onClose: () => void;
}

type ConsoleState = "connecting" | "connected" | "exited" | "closed" | "error";

type ConsoleBadgeColor = "default" | "error" | "success" | "warning";

function stateBadgeColor(state: ConsoleState): ConsoleBadgeColor {
  switch (state) {
    case "connected":
      return "success";
    case "error":
      return "error";
    case "exited":
    case "closed":
      return "warning";
    default:
      return "default";
  }
}

export function VMConsoleModal(props: VMConsoleModalProps) {
  const [connState, setConnState] = createSignal<ConsoleState>("connecting");
  const [statusLabel, setStatusLabel] = createSignal("connecting");
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  let hostEl: HTMLDivElement | undefined;
  let term: Terminal | undefined;
  let fitAddon: FitAddon | undefined;
  let ws: WebSocket | undefined;
  let resizeObserver: ResizeObserver | undefined;
  let disposed = false;

  const encoder = new TextEncoder();

  const closeSocket = () => {
    if (!ws) return;
    const sock = ws;
    ws = undefined;
    sock.onopen = null;
    sock.onmessage = null;
    sock.onerror = null;
    sock.onclose = null;
    if (sock.readyState === WebSocket.OPEN || sock.readyState === WebSocket.CONNECTING) {
      sock.close(1000, "closed");
    }
  };

  const sendResize = (cols: number, rows: number) => {
    if (!ws || ws.readyState !== WebSocket.OPEN || cols <= 0 || rows <= 0) return;
    ws.send(JSON.stringify({ type: "resize", cols, rows }));
  };

  const connect = () => {
    closeSocket();
    if (!term || !fitAddon || disposed) return;

    fitAddon.fit();
    const cols = term.cols > 0 ? term.cols : 80;
    const rows = term.rows > 0 ? term.rows : 24;

    setConnState("connecting");
    setStatusLabel("connecting");
    setErrorMsg(null);

    const url = new URL(at(`/v1/vms/${encodeURIComponent(props.vm.id)}/console`), window.location.href);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    url.searchParams.set("cols", String(cols));
    url.searchParams.set("rows", String(rows));

    let sock: WebSocket;
    try {
      sock = new WebSocket(url.toString());
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to open WebSocket connection.";
      setConnState("error");
      setStatusLabel("error");
      setErrorMsg(msg);
      return;
    }

    sock.binaryType = "arraybuffer";
    ws = sock;

    sock.onopen = () => {
      if (disposed || ws !== sock) return;
      setConnState("connected");
      setStatusLabel("connected");
      fitAddon?.fit();
      if (term) {
        sendResize(term.cols, term.rows);
        term.focus();
      }
    };

    sock.onmessage = (ev) => {
      if (disposed || !term) return;
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
        return;
      }
      if (typeof ev.data === "string") {
        try {
          const parsed = JSON.parse(ev.data) as { type?: string; exit_code?: number };
          if (parsed.type === "exit") {
            const code = typeof parsed.exit_code === "number" ? parsed.exit_code : 0;
            setConnState("exited");
            setStatusLabel(`exited (${code})`);
            term.writeln(`\r\n[process exited with code ${code}]`);
            return;
          }
        } catch {
          /* plain text frame */
        }
        term.write(ev.data);
      }
    };

    sock.onerror = () => {
      if (disposed || ws !== sock) return;
      if (connState() === "connecting") {
        setErrorMsg("WebSocket console connection failed.");
      }
    };

    sock.onclose = (ev) => {
      if (disposed || ws !== sock) return;
      ws = undefined;
      if (connState() === "exited") return;

      if (ev.code === 4401) {
        setConnState("error");
        setStatusLabel("unauthorized");
        setErrorMsg("Authentication required (401) to attach to VM console.");
        return;
      }
      if (ev.code === 4403) {
        setConnState("error");
        setStatusLabel("forbidden");
        setErrorMsg("Permission denied (403): vm:exec capability is required.");
        return;
      }
      if (ev.code !== 1000 && ev.code !== 1005) {
        setConnState("error");
        setStatusLabel(`closed (${ev.code})`);
        setErrorMsg(ev.reason || `Console disconnected cleanly or rejected (code ${ev.code}).`);
        return;
      }
      setConnState("closed");
      setStatusLabel("disconnected");
    };
  };

  onSettled(() => {
    if (!hostEl) return;

    term = new Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono Variable", "JetBrains Mono", ui-monospace, monospace',
      fontSize: 13,
      lineHeight: 1.25,
      theme: {
        background: "#0d1117",
        foreground: "#e6edf3",
        cursor: "#58a6ff",
      },
    });
    fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(hostEl);
    fitAddon.fit();

    const dataSub = term.onData((data) => {
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(encoder.encode(data));
      }
    });
    const resizeSub = term.onResize(({ cols, rows }) => {
      sendResize(cols, rows);
    });

    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(() => {
        fitAddon?.fit();
      });
      resizeObserver.observe(hostEl);
    }

    connect();

    return () => {
      disposed = true;
      dataSub.dispose();
      resizeSub.dispose();
      resizeObserver?.disconnect();
      closeSocket();
      term?.dispose();
    };
  });

  return (
    <void-dialog open size="lg" data-card="vm-console" ref={listen("void-close", () => props.onClose())}>
      <void-dialog-title>
        <div class="ls-console-head">
          <span>Console · {props.vm.name}</span>
          <void-badge size="sm" variant="outline" color={stateBadgeColor(connState())} data-field="console-state">
            {statusLabel()}
          </void-badge>
        </div>
      </void-dialog-title>
      <void-dialog-body>
        <Show when={errorMsg()}>
          {(msg) => <p class="ls-console-err" data-field="console-error">{msg()}</p>}
        </Show>
        <div class="ls-console-wrap">
          <div class="ls-console-term" ref={hostEl} />
        </div>
      </void-dialog-body>
      <void-dialog-actions>
        <Show when={connState() !== "connected" && connState() !== "connecting"}>
          <void-button size="sm" variant="outline" ref={listen("void-click", () => connect())}>
            Reconnect
          </void-button>
        </Show>
        <void-button size="sm" ref={listen("void-click", () => props.onClose())}>
          Close
        </void-button>
      </void-dialog-actions>
    </void-dialog>
  );
}
