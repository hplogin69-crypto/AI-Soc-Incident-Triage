/**
 * JECRC SOC Console Entry Point (console/server.js)
 * Binds strictly to 127.0.0.1:3000.
 */

const { loadConfig } = require("./src/config");
const { createEngineClient } = require("./src/engineClient");
const { createApp } = require("./src/app");

const config = loadConfig();
const engineClient = createEngineClient({
  engineUrl: config.engineUrl,
  engineApiKey: config.engineApiKey,
});
const app = createApp({ config, engineClient });

app.listen(config.port, config.host, () => {
  console.log(`[*] JECRC SOC Console listening on http://${config.host}:${config.port}`);
  console.log(`[*] Forwarding telemetry requests server-to-server to ${config.engineUrl}`);
});
