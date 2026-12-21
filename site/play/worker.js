// The lab terminal's worker: loads Python (WebAssembly) and cindertrace, then runs what the page sends.
// Everything stays in the browser: the runtime, the package and the fake data all come from this site.
import { loadPyodide } from "./runtime/pyodide.mjs";

let P = null;
let captured = "";
const send = (msg) => postMessage(msg);
const out = (stream) => (text) => { captured += text + "\n"; send({ type: stream, text: text + "\n" }); };

const ready = (async () => {
  send({ type: "status", text: "Loading Python (first visit downloads about 13 MB)..." });
  const py = await loadPyodide({ indexURL: new URL("./runtime/", import.meta.url).href });
  py.setStdout({ batched: out("out") });
  py.setStderr({ batched: out("err") });
  send({ type: "status", text: "Loading cindertrace and planting the attacks..." });
  const [zip, play] = await Promise.all([
    fetch(new URL("./cindertrace.zip", import.meta.url)).then((r) => r.arrayBuffer()),
    fetch(new URL("./play.py", import.meta.url)).then((r) => r.text()),
  ]);
  py.unpackArchive(zip, "zip", { extractDir: "/lib/cindertrace-lab" });
  py.FS.writeFile("/lib/cindertrace-lab/cindertrace_play.py", play);
  py.runPython("import os, sys; os.environ['FORCE_COLOR'] = '1'; sys.path.insert(0, '/lib/cindertrace-lab')");
  P = py.pyimport("cindertrace_play");
  send({ type: "ready", challenges: JSON.parse(P.challenges_json()), version: py.runPython("import cindertrace; cindertrace.__version__") });
})().catch((err) => {
  send({ type: "failed", text: String(err && err.message || err) });
});

onmessage = async (e) => {
  const msg = e.data;
  await ready;
  if (!P) return;
  if (msg.type === "run") {
    captured = "";
    try {
      P.run_cell(msg.code, msg.columns || 110);
    } catch (err) {
      send({ type: "err", text: String(err && err.message || err) + "\n" });
    }
    let solved = [];
    try { solved = JSON.parse(P.solved_by(captured)); } catch (err) { solved = []; }
    send({ type: "done", solved: solved });
  }
};
