import { createApp } from "./app.js";
import { loadEnv } from "./config/env.js";

const env = loadEnv();
const app = createApp(env);

app.listen(env.API_PORT, () => {
  console.log(`[prodvet-api] listening on http://localhost:${env.API_PORT}`);
});
