import "@fontsource/inter/latin-400.css";
import "@fontsource/inter/latin-500.css";
import "@fontsource/inter/vietnamese-400.css";
import "@fontsource/inter/vietnamese-500.css";
import "@fontsource/jetbrains-mono/latin-400.css";
import "./styles/tokens.css";
import "./styles/app.css";

import { render } from "preact";
import { App } from "./App";

const root = document.getElementById("app");
if (root) {
  render(<App />, root);
}
