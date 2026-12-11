import type {ReactNode} from "react";
import {nsidText, type Finding} from "./analysis";

export function Grid({headers, rows, empty}: {headers: string[]; rows: ReactNode[][]; empty: string}) {
  if (!rows.length) return empty ? <p className="empty">{empty}</p> : null;
  return <div className="scroll"><table><thead><tr>{headers.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i}>{row.map((v, j) => <td key={j}>{v ?? "—"}</td>)}</tr>)}</tbody></table></div>;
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
