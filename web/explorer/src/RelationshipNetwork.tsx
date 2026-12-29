import {useEffect, useRef, useState} from "react";
import type cytoscape from "cytoscape";
import {detail, number} from "./analyticsModel";
import {path, useRead, type Entity, type Kind} from "./api";
import {networkHref, networkOverview} from "./NetworkLink";
import {Grid} from "./ui";

type NetworkNode = {id: string; kind: Kind | "nameserver_group"; name: string; members?: string[]};
const edgeStyles = {
  delegation: {label: "Zone delegation", color: "#43647b", style: "solid"},
  parent_ns: {label: "Parent NS listing", color: "#985315", style: "dashed"},
  child_ns: {label: "Child-apex NS listing", color: "#087459", style: "dotted"},
  extends: {label: "Extends set", color: "#654296", style: "dashed"},
} as const;
type NetworkEdge = {
  id: string; kind: keyof typeof edgeStyles; source: string; target: string; zone: string | null;
  parent_zone: string | null; observed_at: string | null; evidence_source: "explorer" | "inventory" | null;
  complete: boolean | null; weight: number | null;
};
type NetworkPage = {
  focus: NetworkNode | null; nodes: NetworkNode[]; edges: NetworkEdge[];
  total_nodes: number; total_edges: number; previous_offset: number | null; next_offset: number | null;
};
type Canvas = HTMLDivElement & {cytoscape?: cytoscape.Core};
type NetworkLayout = "force" | "orbit";
type GroupSource = "child" | "referral" | "fallback";
const kindLabel = (kind: NetworkNode["kind"]) =>
  kind === "zone" ? "Zone" : kind === "nameserver_group" ? "Nameserver set" : "Nameserver";
const root: Entity = {kind: "zone", name: "."};

function showLabel(kind: NetworkNode["kind"], count: number) {
  return kind !== "nameserver" || count <= 45;
}

function entity(node: NetworkNode): Entity | null {
  return node.kind === "nameserver_group" ? null : {kind: node.kind, name: node.name};
}

function fitNetwork(graph: cytoscape.Core, anchor: cytoscape.NodeSingular) {
  if (anchor.empty()) {
    graph.fit(undefined, 45);
    return;
  }
  const {x, y} = anchor.position();
  const bounds = graph.elements().boundingBox();
  const radiusX = Math.max(x - bounds.x1, bounds.x2 - x, 1);
  const radiusY = Math.max(y - bounds.y1, bounds.y2 - y, 1);
  const centerX = graph.width() / 2, centerY = graph.height() / 2;
  const zoom = Math.max(graph.minZoom(), Math.min(graph.maxZoom(),
    (centerX - 45) / radiusX, (centerY - 45) / radiusY));
  graph.viewport({zoom, pan: {x: centerX - x * zoom, y: centerY - y * zoom}});
}

function NetworkCanvas({data, context, layout, picked, select}: {
  data: NetworkPage; context: string | null; layout: NetworkLayout; picked: string; select: (id: string) => void;
}) {
  const mount = useRef<Canvas>(null);
  const graph = useRef<cytoscape.Core | null>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState("");
  const [tooltip, setTooltip] = useState<{x: number; y: number; names: string[]; title: string} | null>(null);
  const anchorId = data.focus?.id ?? "zone:.";

  useEffect(() => {
    let disposed = false;
    let observer: ResizeObserver | undefined;
    const container = mount.current;
    void import("cytoscape").then(({default: cytoscape}) => {
      if (disposed || !container) return;
      const instance = cytoscape({
        container,
        elements: [
          ...data.nodes.map(node => ({
            group: "nodes" as const, data: {...node, label: showLabel(node.kind, data.nodes.length) || node.id === data.focus?.id ||
              node.name === "." ? node.name : ""},
            classes: `${node.kind}${node.id === data.focus?.id ? " network-focus" : ""}`,
          })),
          ...data.edges.map(edge => ({
            group: "edges" as const,
            data: {...edge, color: edgeStyles[edge.kind].color,
              width: edge.weight === null ? 2 : Math.min(7, 1.6 + Math.log2(edge.weight + 1)),
              extension: edge.kind === "extends" ? "extends" : ""},
            classes: `${edge.kind}${context === edge.zone && edge.kind !== "delegation" ? " network-context" : ""}`,
          })),
        ],
        style: [
          {selector: "node", style: {
            "width": 20, "height": 20, "label": "data(label)", "font-size": 11, "text-valign": "top",
            "text-outline-width": 2, "text-outline-color": "#fff", color: "#10343c",
            "text-wrap": "wrap", "text-max-width": "160px", "text-overflow-wrap": "anywhere",
          }},
          {selector: "node.zone", style: {"background-color": "#276886"}},
          {selector: "node.nameserver", style: {shape: "diamond", "background-color": "#785486"}},
          {selector: "node.nameserver_group", style: {shape: "round-rectangle", width: 40, "background-color": "#654296"}},
          {selector: "node.network-focus, node[name = '.']", style: {
            "width": 32, "height": 32, "border-width": 3, "border-color": "#153641",
          }},
          {selector: "node.network-picked", style: {"border-width": 3, "border-color": "#0b1115"}},
          {selector: "node.network-hover", style: {label: "data(name)", "z-index": 1}},
          {selector: "edge", style: {
            "curve-style": "bezier", "control-point-step-size": 32, "line-color": "data(color)", "width": "data(width)",
            "target-arrow-shape": "triangle", "target-arrow-color": "data(color)",
          }},
          {selector: "edge.parent_ns", style: {"line-style": edgeStyles.parent_ns.style}},
          {selector: "edge.child_ns", style: {"line-style": edgeStyles.child_ns.style}},
          {selector: "edge.extends", style: {"line-style": "dashed", label: "data(extension)", "font-size": 10,
            "text-background-color": "#fff", "text-background-opacity": 1, color: "#503578"}},
          {selector: "edge.network-context", style: {width: 4, "z-index": 1}},
        ],
        layout: {name: "preset"},
        minZoom: .05,
        maxZoom: 5,
        boxSelectionEnabled: false,
      });
      graph.current = instance;
      Object.defineProperty(container, "cytoscape", {value: instance, configurable: true});
      instance.on("tap", "node, edge", event => select(event.target.id()));
      instance.on("mouseover", "node", event => {
        event.target.addClass("network-hover");
        const group = data.nodes.find(node => node.id === event.target.id() && node.kind === "nameserver_group");
        if (group?.members && event.renderedPosition) {
          const {x, y} = event.renderedPosition;
          setTooltip({x, y, names: group.members, title: group.name});
        }
      });
      instance.on("mouseout", "node", event => {
        event.target.removeClass("network-hover");
        setTooltip(null);
      });
      instance.on("viewport", () => setTooltip(null));
      observer = new ResizeObserver(() => instance.resize());
      observer.observe(container);
      setReady(true);
    }).catch(error => {
      if (!disposed) setError(`Could not render the network: ${String(error)}`);
    });
    return () => {
      disposed = true;
      observer?.disconnect();
      graph.current?.destroy();
      if (container) delete container.cytoscape;
      graph.current = null;
    };
  }, [data, context, select]);

  useEffect(() => {
    const instance = graph.current;
    if (!instance || !ready) return;
    const anchor = instance.getElementById(anchorId);
    const shared = {animate: false, fit: false, nodeDimensionsIncludeLabels: true};
    if (layout === "orbit") {
      const options: cytoscape.ConcentricLayoutOptions = {
        ...shared, name: "concentric", avoidOverlap: true, minNodeSpacing: 35,
        concentric: element => element.id() === anchorId ? 2 : 1, levelWidth: () => 1,
      };
      instance.layout(options).run();
    } else {
      instance.nodes().positions((element, index) => {
        const radius = 44 * Math.sqrt(index + 1), angle = index * 2.399963;
        return element.id() === anchorId ? {x: 0, y: 0} :
          {x: radius * Math.cos(angle), y: radius * Math.sin(angle)};
      });
      anchor.lock();
      const options: cytoscape.CoseLayoutOptions = {
        ...shared, name: "cose", randomize: false, nodeRepulsion: 10000, idealEdgeLength: 110,
        nodeOverlap: 24, componentSpacing: 100, numIter: instance.nodes().length > 300 ? 180 : 350,
      };
      try {
        instance.layout(options).run();
      } finally {
        anchor.unlock();
      }
    }
    fitNetwork(instance, anchor);
  }, [anchorId, layout, ready]);

  useEffect(() => {
    const instance = graph.current;
    if (!instance || !ready) return;
    instance.batch(() => {
      instance.nodes().forEach(element => {
        element.toggleClass("network-picked", element.id() === picked);
        element.data("label", showLabel(element.data("kind"), data.nodes.length) || element.id() === picked ||
          element.id() === data.focus?.id || element.data("name") === "." ? element.data("name") : "");
      });
    });
  }, [data, picked, ready]);

  function zoom(factor: number) {
    const instance = graph.current;
    if (instance) instance.zoom(Math.max(.05, Math.min(5, instance.zoom() * factor)));
  }
  return <>
    <div className="actions analytics-actions" aria-label="Network controls">
      <button onClick={() => zoom(1.25)} aria-label="Zoom in">Zoom +</button>
      <button onClick={() => zoom(.8)} aria-label="Zoom out">Zoom −</button>
      <button onClick={() => {
        const instance = graph.current;
        if (instance) fitNetwork(instance, instance.getElementById(anchorId));
      }}>Fit network</button>
    </div>
    {error ? <p role="alert">{error}</p> : !ready && <p role="status">Rendering relationship network…</p>}
    <div className="analytics-map-wrap"><div ref={mount} className="analytics-map relationship-network" role="img" tabIndex={0}
      aria-label={`DNS relationship network: ${number(data.nodes.length)} nodes, ${number(data.edges.length)} edges`}
      onKeyDown={event => {
        const shift: Record<string, [number, number]> = {
          ArrowLeft: [50, 0], ArrowRight: [-50, 0], ArrowUp: [0, 50], ArrowDown: [0, -50],
        };
        const delta = shift[event.key], instance = graph.current;
        if (delta && instance) {
          event.preventDefault();
          instance.panBy({x: delta[0], y: delta[1]});
        }
      }}/>
      {tooltip && <div role="tooltip" className="analytics-tooltip network-members-tooltip"
        style={{left: `clamp(0px, ${tooltip.x + 12}px, max(0px, 100% - 19rem))`,
          top: `clamp(0px, ${tooltip.y + 12}px, max(0px, 100% - 12rem))`}}>
        <strong>{tooltip.title} members</strong>{tooltip.names.map(name => <span key={name}>{name}</span>)}
      </div>}
    </div>
  </>;
}

function NetworkResults({data, context, depth, grouped, layout, pageHref, focusHref}: {
  data: NetworkPage; context: string | null; depth: string | null; grouped: boolean; layout: NetworkLayout;
  pageHref: (offset: number) => string; focusHref: (entity: Entity) => string;
}) {
  const [picked, setPicked] = useState(data.focus?.id ?? data.nodes[0]?.id ?? "");
  const byId = new Map(data.nodes.map(node => [node.id, node]));
  const selectedNode = byId.get(picked);
  const selectedEdge = data.edges.find(edge => edge.id === picked);
  const selectedEntity = selectedNode && entity(selectedNode);
  const nodeLink = (node: NetworkNode) => {
    const target = entity(node);
    const text = <>{node.name} <small>({kindLabel(node.kind)})</small></>;
    return target ? <a href={focusHref(target)}>{text}</a> :
      <button type="button" className="link" onClick={() => setPicked(node.id)}>{text}</button>;
  };
  const addedMembers = selectedEdge?.kind === "extends" ? (byId.get(selectedEdge.target)?.members ?? [])
    .filter(name => !byId.get(selectedEdge.source)?.members?.includes(name)) : [];

  return <>
    {data.focus && <h2 className="network-name">{kindLabel(data.focus.kind)}: {data.focus.name}</h2>}
    <p className="hint" role="status">{number(data.nodes.length)} of {number(data.total_nodes)} nodes ·{" "}
      {number(data.edges.length)} of {number(data.total_edges)} relationships
      {data.focus ? !depth || depth === "1" ? " · One hop" : ` · ${depth} hops` : ""}.
      {context && <> Originating zone: <a href={focusHref({kind: "zone", name: context})}>{context}</a>.
        Matching links, when recorded on this page, are thicker.</>}</p>
    {(data.previous_offset !== null || data.next_offset !== null) && <nav className="actions" aria-label="Network pages">
      {data.previous_offset !== null && <a href={pageHref(data.previous_offset)}>Previous page</a>}
      {data.next_offset !== null && <a href={pageHref(data.next_offset)}>Next page</a>}
    </nav>}
    {!data.total_edges && <p className="empty">{data.focus ? "No stored relationships for this node." :
      "No stored delegations or nameserver listings yet."}</p>}
    {data.nodes.length > 0 && <>
      <ul className="analytics-legend network-legend" aria-label="Network legend">
        <li><span className="network-zone"/>Zone</li>
        <li><span className="network-ns"/>Nameserver</li>
        {grouped && <li><span className="network-group"/>Nameserver set</li>}
        {Object.entries(edgeStyles).filter(([kind]) => grouped || kind !== "extends").map(([, {label, color, style}]) => <li key={label}>
          <span className="network-edge" style={{borderTopColor: color, borderTopStyle: style}}/>{label}</li>)}
      </ul>
      <NetworkCanvas data={data} context={context} layout={layout} picked={picked} select={setPicked}/>
      <section className="snapshot analytics-selection" aria-label="Network selection">
        {selectedNode && <>
          <h3 className="network-name">{selectedNode.name} <small>({kindLabel(selectedNode.kind)})</small></h3>
          {selectedEntity && <div className="actions">
            {selectedNode.id !== data.focus?.id && <a href={focusHref(selectedEntity)}>Explore {hopLabel(depth)}</a>}
            <a href={detail(selectedEntity.kind, selectedEntity.name)}>Open stored details</a>
          </div>}
          {selectedNode.members?.length ? <><p>Nameserver set members:</p><ul>{selectedNode.members.map(name =>
            <li key={name}><a href={focusHref({kind: "nameserver", name})}>{name}</a></li>)}</ul></> : null}
        </>}
        {selectedEdge && <>
          <h3>{edgeStyles[selectedEdge.kind].label}</h3>
          <p>{nodeLink(byId.get(selectedEdge.source)!)} → {nodeLink(byId.get(selectedEdge.target)!)}</p>
          {selectedEdge.parent_zone && <p>Referring zone: {selectedEdge.parent_zone}</p>}
          {selectedEdge.weight !== null && <p>{number(selectedEdge.weight)} observed descendants</p>}
          {selectedEdge.observed_at && <p>{selectedEdge.complete ? "Complete" : "Partial"} listing ·{" "}
            {selectedEdge.evidence_source === "explorer" ? "Explorer" : "Inventory"} ·{" "}
            <time dateTime={selectedEdge.observed_at}>{new Date(selectedEdge.observed_at).toLocaleString()}</time></p>}
          {addedMembers.length > 0 && <p>Additional nameservers: {addedMembers.join(", ")}.</p>}
        </>}
      </section>
      <details className="snapshot analytics-selection"><summary>Visible nodes</summary>
        <Grid id="network-nodes" headers={["Node", "Explore"]} empty="" rows={data.nodes.map(node => [
          <button type="button" className="link" aria-pressed={node.id === picked} onClick={() => setPicked(node.id)}>
            {node.name} ({kindLabel(node.kind)})</button>, node.id === data.focus?.id ? "Current focus" :
              node.kind === "nameserver_group" ? `${node.members?.length ?? 0} members` : nodeLink(node),
        ])}/>
      </details>
      <details className="snapshot analytics-selection"><summary>Visible relationships</summary>
        <Grid id="network-edges" headers={["Relationship", "From", "To", "Referring zone"]} empty="No relationships on this page."
          rows={data.edges.map(edge => [
            <button type="button" className="link" aria-pressed={edge.id === picked} onClick={() => setPicked(edge.id)}>
              {edgeStyles[edge.kind].label}</button>, nodeLink(byId.get(edge.source)!), nodeLink(byId.get(edge.target)!), edge.parent_zone,
          ])}/>
      </details>
    </>}
  </>;
}

function hopLabel(depth: string | null) {
  return !depth || depth === "1" ? "one hop" : `${depth} hops`;
}

export function RelationshipNetwork({params}: {params: URLSearchParams}) {
  const kindParam = params.get("kind"), nameParam = params.get("name");
  const zone = params.get("zone"), offset = params.get("offset"), depth = params.get("depth");
  const grouped = kindParam !== "nameserver" && params.get("grouped") !== "0";
  const sourceParam = params.get("group_source");
  const groupSource: GroupSource = sourceParam === "referral" || sourceParam === "fallback" ? sourceParam : "child";
  const layout = params.get("layout") === "orbit" ? "orbit" : "force";
  const withLayout = (target: string) => layout === "orbit" ? `${target}&layout=orbit` : target;
  const focusHref = (entity: Entity) => {
    const target = new URLSearchParams(withLayout(networkHref(entity)).slice(1));
    if (depth) target.set("depth", depth);
    if (params.get("grouped") === "0") target.set("grouped", "0");
    if (groupSource !== "child") target.set("group_source", groupSource);
    return `#${target}`;
  };
  const href = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [key, value] of Object.entries(changes)) {
      if (value === null) next.delete(key); else next.set(key, value);
    }
    return `#${next}`;
  };
  const url = path("analytics/relationship-network", {
    ...(kindParam !== null && {kind: kindParam}), ...(nameParam !== null && {name: nameParam}),
    ...(zone && {zone}), ...(offset && {offset}),
    ...(depth && {depth}), ...(grouped && {grouped: "true"}),
    ...(grouped && groupSource !== "child" && {group_source: groupSource}),
  });
  const read = useRead<NetworkPage>(url);
  const [kind, setKind] = useState<Kind>("zone");
  const [name, setName] = useState("");

  return <><div className="eyebrow">Public observations</div><h1>Relationship Network</h1>
    <p className="intro">Explore recorded zone delegations and nameserver listings across the inventory.
      A listing is not proof that the nameserver answers authoritatively.</p>
    <div className="actions analytics-actions">
      <a href={withLayout(networkOverview)}>Network overview</a>
      <a href={focusHref(root)}>DNS root ({hopLabel(depth)})</a>
      <label>Layout algorithm <select value={layout}
        onChange={event => {location.hash = href({layout: event.target.value === "orbit" ? "orbit" : null});}}>
        <option value="force">Force-directed (scattered)</option>
        <option value="orbit">Orbit (circular)</option>
      </select></label>
      <label>Number of hops <select value={depth ?? (kindParam ? "1" : "")}
        onChange={event => {location.hash = href({depth: event.target.value || null, offset: null});}}>
        {!kindParam && <option value="">All observed</option>}
        {Array.from({length: 6}, (_, i) => <option value={i + 1} key={i}>{i + 1} {i ? "hops" : "hop"}</option>)}
      </select></label>
      {kindParam !== "nameserver" && <>
        <label><input type="checkbox" checked={grouped}
          onChange={event => {location.hash = href({grouped: event.target.checked ? null : "0", offset: null});}}/>
          Group nameservers</label>
        <label>Grouping source <select value={groupSource} disabled={!grouped}
          onChange={event => {location.hash = href({group_source: event.target.value, offset: null});}}>
          <option value="child">Child-apex NS listings</option>
          <option value="referral">Parent referral NS listings</option>
          <option value="fallback">Child-apex, falling back to referrals</option>
        </select></label>
      </>}
    </div>
    {grouped && <p className="hint">Groups use the selected listing source; other relationship edges connect to a group only
      when their full nameserver set matches. In fallback mode, a zone uses its child-apex listing when available,
      otherwise its parent referral. An “extends” arrow points to an immediate larger set. Hover over or select a
      set to see its nameservers.</p>}
    <form className="actions analytics-actions" onSubmit={event => {
      event.preventDefault();
      if (name.trim()) location.hash = focusHref({kind, name: name.trim()});
    }}>
      <label>Node type <select value={kind} onChange={event => setKind(event.target.value === "nameserver" ? "nameserver" : "zone")}>
        <option value="zone">Zone</option><option value="nameserver">Nameserver</option>
      </select></label>
      <label>Node name<input type="search" value={name} onChange={event => setName(event.target.value)}
        maxLength={255} placeholder="example.org." required/></label>
      <button type="submit" disabled={!name.trim()}>Explore {hopLabel(depth)}</button>
    </form>
    {read?.error ? <p role="alert">Relationship Network unavailable: {read.error}</p> : !read?.data ?
      <p role="status">Loading relationship network…</p> : <NetworkResults key={url} data={read.data} context={zone}
        depth={depth} grouped={grouped} layout={layout} focusHref={focusHref}
        pageHref={offset => href({offset: offset ? String(offset) : null})}/>}
  </>;
}
