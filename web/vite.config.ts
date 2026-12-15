import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig, type Plugin } from "vite";

const publicFiles = [
  "manifest.webmanifest", "icons/sovra-192.png", "icons/sovra-512.png",
  "crypto-wasm/sovra_client_wasm.js", "crypto-wasm/sovra_client_wasm_bg.wasm",
];
const contentSecurityPolicy = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'"
].join("; ");

function staticPwa(): Plugin {
  return {
    name: "sovra-static-pwa",
    apply: "build",
    transformIndexHtml() {
      return [{
        tag: "meta",
        attrs: {
          "http-equiv": "Content-Security-Policy",
          content: contentSecurityPolicy
        },
        injectTo: "head-prepend"
      }];
    },
    generateBundle: {
      order: "post",
      handler(_options, bundle) {
        const worker = readFileSync(new URL("./pwa/service-worker.js", import.meta.url), "utf8");
        const hash = createHash("sha256").update(worker);
        const files = new Set(["index.html", ...publicFiles]);

        for (const [fileName, entry] of Object.entries(bundle).sort(([left], [right]) => left.localeCompare(right))) {
          if (fileName === "index.html" || fileName.startsWith("assets/")) {
            files.add(fileName);
            hash.update(fileName).update(entry.type === "chunk" ? entry.code : entry.source);
          }
        }
        for (const fileName of publicFiles) {
          hash.update(fileName).update(readFileSync(new URL(`./public/${fileName}`, import.meta.url)));
        }

        const source = [
          `self.SOVRA_STATIC_FILES = ${JSON.stringify([...files])};`,
          `self.SOVRA_STATIC_VERSION = ${JSON.stringify(hash.digest("hex"))};`,
          worker
        ].join("\n");
        this.emitFile({ type: "asset", fileName: "sw.js", source });
      }
    }
  };
}

export default defineConfig({
  build: {
    assetsInlineLimit: 0,
    rolldownOptions: {
      input: {
        app: fileURLToPath(new URL("./index.html", import.meta.url)),
        "crypto-port": fileURLToPath(new URL("./src/crypto/port.ts", import.meta.url)),
      },
      preserveEntrySignatures: "strict",
    },
  },
  plugins: [svelte(), staticPwa()]
});
