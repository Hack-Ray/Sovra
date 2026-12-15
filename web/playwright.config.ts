import { defineConfig } from "@playwright/test";

const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;

export default defineConfig({
  testDir: "tests/e2e",
  use: {
    baseURL: "http://localhost:4173",
    ...(executablePath && { launchOptions: { executablePath } })
  },
  projects: [
    { name: "PC", use: { viewport: { width: 1440, height: 900 } } },
    { name: "手機", use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } }
  ],
  webServer: {
    command: "npm run build -- --mode e2e --config vite.e2e.config.ts && npm run preview -- --host localhost --port 4173 --strictPort",
    url: "http://localhost:4173",
    timeout: 180_000,
    reuseExistingServer: false
  }
});
