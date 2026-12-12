import { Route } from "react-router-dom";
import type { Area } from "../../shell/area";
function Placeholder() { return <div className="page"><h2>Network inventory</h2></div>; }
export const area: Area = { id: "inventory", routes: <><Route path="/inventory/*" element={<Placeholder />} /></> };
