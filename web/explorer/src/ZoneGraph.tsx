import {useEffect, useRef, useState, type KeyboardEvent} from "react";
import type cytoscape from "cytoscape";
import {coverage, nodeStatus, number, statusColor, subtreeCounts, subtreeText, type Graph, type Node, type Overlay} from "./analyticsModel";

type Core = cytoscape.Core;
type TestableMap = HTMLDivElement & {cytoscape?: Core};
type Tooltip = {x: number; y: number; text: string} | null;
const WIDTH = 1000, HEIGHT = 630;
const shareDefinitions: Record<Exclude<Overlay, "delegations">, string> = {
  dnssec: "Secure / validated DNSSEC results",
  ipv6: "IPv6-present / known IPv6 results",
  health: "Good or fair / scored zones",
  freshness: "Fresh or recent / zones with known age",
};

function shareColor(ratio: number | null) {
  if (ratio === null) return "#788785";
  const colors = [[180, 72, 58], [220, 166, 68], [20, 133, 93]];
  const segment = ratio <= .5 ? 0 : 1;
  const amount = ratio <= .5 ? ratio * 2 : (ratio - .5) * 2;
  const rgb = colors[segment].map((value, i) => Math.round(value + (colors[segment + 1][i] - value) * amount));
  return `rgb(${rgb.join(",")})`;
}

function nodeElements(graph: Graph, overlay: Overlay, selected: string) {
  return graph.nodes.map((node, i) => ({
    data: {
      id: node.name,
      name: node.name,
      status: nodeStatus(node, overlay),
      color: statusColor(nodeStatus(node, overlay)),
      label: graph.nodes.length <= 45 || selected === node.name || node.name === "." ?
        (node.name.length > 25 ? `${node.name.slice(0, 23)}…` : node.name) : "",
      size: node.name === "." ? 24 : node.hidden_children ? 19 : 12,
      descendants: node.descendants,
    },
    classes: selected === node.name ? "analytics-selected" : "",
    position: {
      x: WIDTH / 2 + 27 * Math.sqrt(i) * Math.cos(i * 2.39996),
      y: HEIGHT / 2 + 22 * Math.sqrt(i) * Math.sin(i * 2.39996),
    },
  }));
}

function edgeColor(node: Node, overlay: Overlay) {
  return overlay === "delegations" ? "#718a88" : shareColor(coverage(subtreeCounts(node, overlay), overlay).ratio);
}

function tooltipForNode(node: Node, overlay: Overlay) {
  return `${node.name} · ${number(node.descendants)} descendants\n${subtreeText(node, overlay)}`;
}

function tooltipForEdge(graph: Graph, parent: string, child: string, weight: number, overlay: Overlay) {
  const node = graph.nodes.find(item => item.name === child);
  return `${parent} → ${child} · ${number(weight)} descendants\n${node ? subtreeText(node, overlay) : ""}`;
}

export function ZoneGraph({graph, overlay, selected, select}: {
  graph: Graph;
  overlay: Overlay;
  selected: string;
  select: (name: string) => void;
}) {
  const mount = useRef<TestableMap | null>(null);
  const cy = useRef<Core | null>(null);
  const overlayRef = useRef(overlay);
  const selectedRef = useRef(selected);
  const selectRef = useRef(select);
  const [tooltip, setTooltip] = useState<Tooltip>(null);
  const [ready, setReady] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  overlayRef.current = overlay;
  selectedRef.current = selected;
  selectRef.current = select;

  useEffect(() => {
    let disposed = false;
    let observer: ResizeObserver | undefined;
    let instance: Core | undefined;
    void import("cytoscape").then(({default: cytoscape}) => {
      const container = mount.current;
      if (disposed || !container) return;
      const elements = [
        ...nodeElements(graph, overlayRef.current, selectedRef.current).map(item => ({group: "nodes" as const, ...item})),
        ...graph.edges.map(edge => {
          const child = graph.nodes.find(node => node.name === edge.child);
          return {
            group: "edges" as const,
            data: {
              id: `edge:${edge.child}`,
              source: edge.parent,
              target: edge.child,
              parent: edge.parent,
              child: edge.child,
              weight: edge.weight,
              color: child ? edgeColor(child, overlayRef.current) : "#718a88",
              width: Math.min(11, 1 + Math.log2(edge.weight + 1)),
              share: child && overlayRef.current !== "delegations" ?
                coverage(subtreeCounts(child, overlayRef.current), overlayRef.current).ratio : null,
            },
          };
        }),
      ];
      instance = cytoscape({
        container,
        elements,
        style: [
          {selector: "node", style: {
            "background-color": "data(color)", "width": "data(size)", "height": "data(size)",
            "label": "data(label)", "font-size": 11, "color": "#10343c", "text-outline-color": "#fff",
            "text-outline-width": 2, "text-valign": "top", "text-halign": "center",
          }},
          {selector: "node.analytics-selected", style: {"border-width": 3, "border-color": "#151d22"}},
          {selector: "edge", style: {
            "line-color": "data(color)", "width": "data(width)", "opacity": .82,
            "curve-style": "bezier", "target-arrow-shape": "triangle", "target-arrow-color": "data(color)",
            "arrow-scale": .7,
          }},
        ],
        layout: {
          name: "cose", randomize: false, animate: false, fit: true, padding: 38,
          nodeRepulsion: 6000, idealEdgeLength: 75, edgeElasticity: 100, gravity: 30, numIter: 350,
          componentSpacing: 70, nestingFactor: 1.2,
        },
        minZoom: .5,
        maxZoom: 5,
        wheelSensitivity: .2,
        userZoomingEnabled: true,
        userPanningEnabled: true,
        boxSelectionEnabled: false,
      });
      cy.current = instance;
      setReady(true);
      Object.defineProperty(container, "cytoscape", {value: instance, configurable: true});
      instance.on("tap", "node", event => selectRef.current(event.target.data("name")));
      instance.on("mouseover", "node", event => {
        const node = graph.nodes.find(item => item.name === event.target.data("name"));
        if (node) setTooltip({x: event.renderedPosition?.x ?? 0, y: event.renderedPosition?.y ?? 0,
          text: tooltipForNode(node, overlayRef.current)});
      });
      instance.on("mouseover", "edge", event => setTooltip({
        x: event.renderedPosition?.x ?? 0, y: event.renderedPosition?.y ?? 0,
        text: tooltipForEdge(graph, event.target.data("parent"), event.target.data("child"),
          event.target.data("weight"), overlayRef.current),
      }));
      instance.on("mousemove", "node, edge", event => setTooltip(previous => previous ? {
        ...previous, x: event.renderedPosition?.x ?? previous.x, y: event.renderedPosition?.y ?? previous.y,
      } : previous));
      instance.on("mouseout", "node, edge", () => setTooltip(null));
      observer = new ResizeObserver(() => instance?.resize());
      observer.observe(container);
    }).catch(error => {
      if (!disposed) setLoadError(`Could not load Zone Map: ${String(error)}`);
    });
    return () => {
      disposed = true;
      observer?.disconnect();
      const container = mount.current;
      if (container && container.cytoscape === instance) delete container.cytoscape;
      instance?.destroy();
      if (cy.current === instance) cy.current = null;
    };
  }, [graph]);

  useEffect(() => {
    const instance = cy.current;
    if (!instance) return;
    const byName = new Map(graph.nodes.map(node => [node.name, node]));
    instance.batch(() => {
      instance.nodes().forEach(element => {
        const node = byName.get(element.data("name"));
        if (!node) return;
        const status = nodeStatus(node, overlay);
        element.data({
          status,
          color: statusColor(status),
          label: graph.nodes.length <= 45 || selected === node.name || node.name === "." ?
            (node.name.length > 25 ? `${node.name.slice(0, 23)}…` : node.name) : "",
        });
        element.toggleClass("analytics-selected", selected === node.name);
      });
      instance.edges().forEach(element => {
        const node = byName.get(element.data("child"));
        if (!node) return;
        const ratio = overlay === "delegations" ? null : coverage(subtreeCounts(node, overlay), overlay).ratio;
        element.data({
          color: overlay === "delegations" ? "#718a88" : shareColor(ratio),
          share: ratio,
        });
      });
    });
  }, [graph, overlay, selected]);

  function panKey(e: KeyboardEvent<HTMLDivElement>) {
    const shift: Record<string, [number, number]> = {
      ArrowLeft: [50, 0], ArrowRight: [-50, 0], ArrowUp: [0, 50], ArrowDown: [0, -50],
    };
    const amount = shift[e.key];
    if (amount && cy.current) {
      e.preventDefault();
      const pan = cy.current.pan();
      cy.current.pan({x: pan.x + amount[0], y: pan.y + amount[1]});
    }
  }

  function zoom(factor: number) {
    const instance = cy.current;
    if (!instance) return;
    const current = instance.zoom();
    instance.zoom(Math.max(.5, Math.min(5, current * factor)));
  }

  function fit() {
    cy.current?.fit(undefined, 38);
  }

  return <><div className="actions analytics-actions" aria-label="Map controls">
    <button onClick={() => zoom(1.25)} aria-label="Zoom in">Zoom +</button>
    <button onClick={() => zoom(.8)} aria-label="Zoom out">Zoom −</button>
    <button onClick={fit}>Fit map</button>
  </div>
    {loadError && <p role="alert">{loadError}</p>}
    {!ready && !loadError && <p role="status">Rendering delegation graph…</p>}
    <div className="analytics-map-wrap">
      <div ref={mount} className="analytics-map" role="img" tabIndex={0} onKeyDown={panKey}
        aria-label={`Delegation network: ${number(graph.nodes.length)} zones, ${number(graph.edges.length)} edges, ${overlay} overlay`}/>
      {tooltip && <div className="analytics-tooltip" role="status" style={{left: tooltip.x + 12, top: tooltip.y + 12}}>
        {tooltip.text.split("\n").map((line, index) => <span key={`${index}:${line}`}>{line}</span>)}
      </div>}
    </div>
    {overlay !== "delegations" && <div className="analytics-share-legend" aria-label="Subtree coverage legend">
      <span>0%</span><span className="analytics-share-gradient"/><span>100%</span>
      <small>{shareDefinitions[overlay]}; grey means no conclusive evidence.</small>
    </div>}
  </>;
}
