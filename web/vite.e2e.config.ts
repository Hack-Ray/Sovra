import { fileURLToPath } from "node:url";
import { mergeConfig } from "vite";
import production from "./vite.config";

export default mergeConfig(production, {
  build: {
    rolldownOptions: {
      input: {
        app: fileURLToPath(new URL("./index.html", import.meta.url)),
        "message-storage": fileURLToPath(new URL("./src/messages/browser.ts", import.meta.url)),
      },
      preserveEntrySignatures: "strict",
    },
  },
});
