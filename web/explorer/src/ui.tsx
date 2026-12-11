import {useEffect, useId, useRef, useState, type ReactNode} from "react";
import {nsidText, type Finding} from "./analysis";

export function matches(query: string, ...values: (string | number | null | undefined)[]) {
  const q = query.trim().toLowerCase();
  return !q || values.some(v => v != null && String(v).toLowerCase().includes(q));
}

export function TableFrame({id, headers, children}: {id: string; headers: string[]; children: ReactNode}) {
  const instance = useId();
  const key = `explorer.columns.${id}`;
  function readPreferences(): {hidden: string[]; error?: string} {
    try {
      const saved: unknown = JSON.parse(localStorage.getItem(key) ?? "[]");
      if (!Array.isArray(saved) || !saved.every(v => typeof v === "string")) throw new Error("Invalid column preferences");
      const hidden = [...new Set(saved.filter(h => headers.includes(h)))];
      if (hidden.length >= headers.length) throw new Error("All columns were hidden; defaults restored");
      return {hidden};
    } catch (e) {
      return {hidden: [], error: `Column preferences could not be loaded: ${e instanceof Error ? e.message : String(e)}`};
    }
  }
  const [preferences, setPreferences] = useState(readPreferences);
  const columnsKey = headers.join("|");
  useEffect(() => {
    const reload = () => setPreferences(readPreferences());
    window.addEventListener("explorer-columns-change", reload);
    window.addEventListener("storage", reload);
    return () => {
      window.removeEventListener("explorer-columns-change", reload);
      window.removeEventListener("storage", reload);
    };
  }, [key, columnsKey]);
  const hidden = preferences.hidden.filter(h => headers.includes(h));
  function save(next: string[]) {
    try {
      localStorage.setItem(key, JSON.stringify(next)); setPreferences({hidden: next});
      window.dispatchEvent(new Event("explorer-columns-change"));
    }
    catch (e) { setPreferences({hidden: next, error: `Column preferences could not be saved: ${e instanceof Error ? e.message : String(e)}`}); }
  }
  const selectors = headers.flatMap((h, i) => hidden.includes(h) ?
    [`[data-table-instance="${instance}"] > .scroll > table > thead > tr > :nth-child(${i + 1})`,
      `[data-table-instance="${instance}"] > .scroll > table > tbody > tr > :nth-child(${i + 1})`] : []);
  return <section className="table-frame" data-table-instance={instance} aria-label={`${id} table`}>
    <details className="column-picker"><summary>Columns</summary><div role="group" aria-label="Visible columns">
      {headers.map(h => <label className="check" key={h}><input type="checkbox" checked={!hidden.includes(h)}
        disabled={!hidden.includes(h) && headers.length - hidden.length === 1}
        onChange={e => save(e.target.checked ? hidden.filter(v => v !== h) : [...hidden, h])}/>{h}</label>)}
      <button type="button" onClick={() => save([])}>Reset columns</button></div></details>
    {preferences.error && <p role="alert">{preferences.error}</p>}
    {selectors.length > 0 && <style>{`${selectors.join(",")}{display:none}`}</style>}
    <div className="scroll" tabIndex={0} role="region" aria-label="Scrollable table">{children}</div>
  </section>;
}

export function SidePanel({title, close, busy = false, children}: {title: string; close: () => void; busy?: boolean; children: ReactNode}) {
  const dialog = useRef<HTMLDialogElement>(null), heading = useId();
  useEffect(() => {
    const node = dialog.current;
    const opener = document.activeElement;
    node?.showModal();
    return () => { node?.close(); if (opener instanceof HTMLElement && opener.isConnected) opener.focus(); };
  }, []);
  return <dialog ref={dialog} className="side-panel" aria-labelledby={heading} aria-busy={busy}
    onCancel={e => {e.preventDefault(); if (!busy) close();}}>
    <div className="panel-title"><h2 id={heading}>{title}</h2><button type="button" disabled={busy} onClick={close} aria-label="Close panel">Close</button></div>
    {children}
  </dialog>;
}

export function Grid({id, headers, rows, empty}: {id: string; headers: string[]; rows: ReactNode[][]; empty: string}) {
  if (!rows.length) return empty ? <p className="empty">{empty}</p> : null;
  return <TableFrame key={id} id={id} headers={headers}><table><thead><tr>{headers.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>{row.map((v, j) => <td key={j}>{v ?? "—"}</td>)}</tr>)}</tbody></table></TableFrame>;
}

const ICON = {ok: "✓", info: "i", warn: "!", error: "✗"} as const;
export function Findings({items}: {items: Finding[]}) {
  if (!items.length) return null;
  return <ul className="findings">{items.map((f, i) =>
    <li key={i} className={`finding f-${f.level}`}><span className="finding-icon" aria-label={f.level}>{ICON[f.level]}</span>{f.text}</li>)}</ul>;
}

export function Nsid({hex}: {hex?: string | null}) {
  const text = nsidText(hex);
  return text ? <code className="nsid" title={`NSID payload (hex): ${hex}`}>{text}</code> : null;
}
