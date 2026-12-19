const [port, ...urls] = process.argv.slice(2);
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function first(url) {
  const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" })).json();
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((done) => socket.addEventListener("open", done));
  let next = 0;
  const waiting = new Map();
  let answer = null;
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id) waiting.get(message.id)?.(message.result);
    if (message.method === "Network.responseReceived" && message.params.type === "Document" && !answer) {
      answer = message.params.response;
    }
  });
  const send = (method, params = {}) =>
    new Promise((done) => {
      waiting.set(++next, done);
      socket.send(JSON.stringify({ id: next, method, params }));
    });
  await send("Network.enable");
  await send("Emulation.setScriptExecutionDisabled", { value: true });
  await send("Page.navigate", { url });
  for (let i = 0; i < 40 && !answer; i++) await sleep(500);
  await sleep(3000);
  const { root } = await send("DOM.getDocument");
  const { outerHTML } = await send("DOM.getOuterHTML", { nodeId: root.nodeId });
  const title = /<title[^>]*>(.*?)<\/title>/is.exec(outerHTML)?.[1].replace(/\s+/g, " ").slice(0, 70) ?? "";
  console.log([url, answer?.status, answer?.protocol, outerHTML.length, JSON.stringify(title)].join(","));
  await fetch(`http://127.0.0.1:${port}/json/close/${target.id}`);
  socket.close();
}

for (const url of urls) await first(url);
