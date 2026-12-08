import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { InspectorApp } from "@sieve/devtools-inspector";

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <InspectorApp />
    </StrictMode>,
  );
}
