import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

/**
 * Two front ends live in this folder:
 *  - the console (src/app): the redesigned UI, runs on in-browser demo data. Default.
 *  - the classic app (src/App.tsx): wired to the FastAPI backend. Build with VITE_CLASSIC=1.
 */
const root = createRoot(document.getElementById("root")!);

if (import.meta.env.VITE_CLASSIC === "1") {
  void import("./classic").then(({ renderClassic }) => renderClassic(root));
} else {
  void import("./app/App").then(({ ConsoleApp }) =>
    root.render(
      <StrictMode>
        <ConsoleApp />
      </StrictMode>
    )
  );
}
