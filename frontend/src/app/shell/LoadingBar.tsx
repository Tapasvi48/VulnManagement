/**
 * The shell's global loading signal: a slim bar sliding along the top edge of the top bar while
 * any backend request the user waits for is in flight (data/platform.ts counts them; background
 * polling of jobs, prioritization and imports is not counted). It shows only after 150 ms, so
 * fast calls do not flicker, and fades out when the last request ends.
 */
import { useEffect, useState } from "react";
import { useInFlight } from "../data/platform";
import { cx } from "../ui/kit";

const SHOW_AFTER_MS = 150;

export function TopLoadingBar() {
  const busy = useInFlight() > 0;
  const [shown, setShown] = useState(false);
  useEffect(() => {
    if (!busy) { setShown(false); return; }
    const t = window.setTimeout(() => setShown(true), SHOW_AFTER_MS);
    return () => window.clearTimeout(t);
  }, [busy]);
  return <div className={cx("top-loading", shown && "on")} aria-hidden><div /></div>;
}
