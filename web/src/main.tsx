/**
 * Entry point: mounts the app inside StrictMode with the i18n provider,
 * after the palette stylesheet.
 */
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { I18nProvider } from "./i18n";
import "./index.css";

const root = document.getElementById("root");
if (root === null) {
  throw new Error("index.html must contain a #root element");
}

createRoot(root).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>,
);
