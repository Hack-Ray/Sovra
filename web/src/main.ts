import { mount } from "svelte";
import "@fontsource-variable/inter";
import "@fontsource-variable/noto-sans-tc";
import "../../docs/design/tokens.css";
import "./shell.css";
import App from "./App.svelte";
import { registerServiceWorker } from "./pwa";
import { applyTheme, COLOR_SCHEME_QUERY, readTheme } from "./theme";

const target = document.getElementById("app");
if (!target) {
  throw new Error("Sovra application root is missing");
}

const initialTheme = readTheme();
const systemTheme = window.matchMedia(COLOR_SCHEME_QUERY);
applyTheme(initialTheme, systemTheme.matches);
mount(App, { target, props: { initialTheme, systemTheme } });
registerServiceWorker();
