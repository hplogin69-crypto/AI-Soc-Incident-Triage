/**
 * Configuration loader and fail-fast validator for JECRC SOC Console.
 * Never logs or exposes secret values.
 */

const path = require("node:path");
const dotenv = require("dotenv");
const { DEFAULT_TIMEZONE, isValidTimeZone } = require("../public/js/time-format");

const REQUIRED_KEYS = [
  "ENGINE_URL",
  "ENGINE_API_KEY",
  "SESSION_SECRET",
  "CONSOLE_USER",
  "CONSOLE_PASSWORD_HASH",
];

function isMissingOrPlaceholder(val) {
  if (!val || typeof val !== "string") {
    return true;
  }
  const trimmed = val.trim();
  return trimmed.length === 0 || trimmed.startsWith("replace-with-");
}

function loadConfig(options = {}) {
  const { envPath = path.resolve(__dirname, "..", ".env"), loadEnvFile = true } = options;

  if (loadEnvFile) {
    dotenv.config({ path: envPath, quiet: true });
  }

  const missing = REQUIRED_KEYS.filter((key) => isMissingOrPlaceholder(process.env[key]));
  if (missing.length > 0) {
    throw new Error(
      `Startup aborted: missing or placeholder console environment variable(s): ${missing.join(", ")}. ` +
        "Run `npm run setup-env` inside console/ to configure console/.env."
    );
  }

  const engineUrl = process.env.ENGINE_URL.trim().replace(/\/+$/, "");
  let parsedUrl;
  try {
    parsedUrl = new URL(engineUrl);
  } catch {
    throw new Error("Invalid ENGINE_URL format in console/.env.");
  }

  if (parsedUrl.hostname !== "127.0.0.1" && parsedUrl.hostname !== "localhost") {
    throw new Error(
      `Refusing non-local ENGINE_URL host '${parsedUrl.hostname}'. Bind ENGINE_URL to 127.0.0.1 or localhost.`
    );
  }

  const port = Number.parseInt(process.env.CONSOLE_PORT || "3000", 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid CONSOLE_PORT value.");
  }

  const consoleTimezone = (process.env.CONSOLE_TIMEZONE || DEFAULT_TIMEZONE).trim() || DEFAULT_TIMEZONE;
  if (!isValidTimeZone(consoleTimezone)) {
    throw new Error(`Invalid CONSOLE_TIMEZONE '${consoleTimezone}'. Expected a valid IANA zone such as Asia/Kolkata.`);
  }

  return {
    host: "127.0.0.1",
    port,
    engineUrl,
    engineApiKey: process.env.ENGINE_API_KEY.trim(),
    sessionSecret: process.env.SESSION_SECRET.trim(),
    consoleUser: process.env.CONSOLE_USER.trim(),
    consolePasswordHash: process.env.CONSOLE_PASSWORD_HASH.trim(),
    consoleTimezone,
  };
}

module.exports = {
  loadConfig,
  REQUIRED_KEYS,
};
