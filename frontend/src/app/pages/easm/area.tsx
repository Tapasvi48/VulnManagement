import { Route } from "react-router-dom";
import type { Area } from "../../shell/area";
function Placeholder() { return <div className="page"><h2>External ASM</h2></div>; }
export const area: Area = { id: "easm", routes: <><Route path="/easm/*" element={<Placeholder />} /></> };
