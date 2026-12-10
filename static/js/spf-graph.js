// Zero-dependency inline SVG horizontal SPF lookup tree renderer.

import { createRfcLink } from "./rfcs.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const NODE_W = 268;
const NODE_H = 64;
const H_GAP = 64;
const V_GAP = 18;
const PAD_X = 20;
const PAD_Y = 20;

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  if (text !== null) {
    node.textContent = text;
  }
  return node;
}

function domEl(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") {
      node.className = v;
    } else if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function truncateLabel(str, maxLen = 32) {
  if (!str) return "";
  return str.length > maxLen ? `${str.slice(0, maxLen - 1)}…` : str;
}

function buildVisualTree(spfNode, depth = 0) {
  const children = (spfNode.children || []).map((c) => buildVisualTree(c, depth + 1));

  // Surface unreachable mechanisms (after `all`) as explicit dead branches.
  const deadMechs = (spfNode.mechanisms || []).filter((m) => m.unreachable);
  for (const dead of deadMechs) {
    children.push({
      id: `${spfNode.domain}-dead-${dead.raw}`,
      domain: dead.raw,
      raw: spfNode.raw,
      mechanisms: [dead],
      issues: [
        {
          code: "DEAD_AFTER_ALL",
          severity: "error",
          message: `'${dead.raw}' appears after 'all' in ${spfNode.domain} and is never evaluated.`,
        },
      ],
      lookupCost: 0,
      isDead: true,
      depth: depth + 1,
      children: [],
    });
  }

  const hasError = (spfNode.issues || []).some((i) => i.severity === "error");
  const hasWarn = (spfNode.issues || []).some((i) => i.severity === "warn");

  return {
    id: `${depth}:${spfNode.domain}`,
    domain: spfNode.domain,
    raw: spfNode.raw,
    mechanisms: spfNode.mechanisms || [],
    issues: spfNode.issues || [],
    lookupCost: spfNode.lookupCost ?? 0,
    isDead: false,
    status: hasError ? "error" : hasWarn ? "warn" : "ok",
    depth,
    children,
  };
}

function measureSubtreeLeaves(vNode) {
  if (vNode.children.length === 0) {
    vNode.leafSpan = 1;
    return 1;
  }
  let sum = 0;
  for (const child of vNode.children) {
    sum += measureSubtreeLeaves(child);
  }
  vNode.leafSpan = sum;
  return sum;
}

function assignPositions(vNode, startRow, nodes, edges) {
  const x = PAD_X + vNode.depth * (NODE_W + H_GAP);
  const centerRow = startRow + (vNode.leafSpan - 1) / 2;
  const y = PAD_Y + centerRow * (NODE_H + V_GAP);

  vNode.x = x;
  vNode.y = y;
  nodes.push(vNode);

  let cursorRow = startRow;
  for (const child of vNode.children) {
    assignPositions(child, cursorRow, nodes, edges);
    edges.push({ from: vNode, to: child });
    cursorRow += child.leafSpan;
  }
}

function renderInspector(vNode, inspectorContainer) {
  inspectorContainer.replaceChildren();

  const costBadge = domEl(
    "span",
    {
      className: `badge ${
        vNode.isDead
          ? "badge--error"
          : vNode.status === "error"
          ? "badge--error"
          : vNode.status === "warn"
          ? "badge--warn"
          : "badge--pass"
      }`,
    },
    vNode.isDead ? "UNREACHABLE (after -all)" : `+${vNode.lookupCost} lookups`
  );

  const header = domEl("div", { className: "inspector-title" }, [
    domEl("strong", {}, vNode.domain),
    costBadge,
  ]);
  inspectorContainer.appendChild(header);

  if (vNode.raw) {
    inspectorContainer.appendChild(domEl("code", { className: "code-line" }, vNode.raw));
  }

  if (vNode.mechanisms.length > 0) {
    const mechWrap = domEl("div", { className: "mech-list" });
    for (const m of vNode.mechanisms) {
      const label = m.cost > 0 ? `${m.raw} (+${m.cost})` : m.raw;
      mechWrap.appendChild(
        domEl(
          "span",
          { className: `mech-chip${m.unreachable ? " mech-chip--dead" : ""}` },
          label
        )
      );
    }
    inspectorContainer.appendChild(mechWrap);
  }

  if (vNode.issues.length > 0) {
    const ul = domEl("ul", { className: "issue-list" });
    for (const issue of vNode.issues) {
      const sevClass =
        issue.severity === "error"
          ? "badge--error"
          : issue.severity === "warn"
          ? "badge--warn"
          : "badge--info";
      const rfcLink = createRfcLink(issue.code);
      const headChildren = [
        domEl("span", { className: `badge ${sevClass}` }, issue.severity.toUpperCase()),
        domEl("code", {}, issue.code),
      ];
      if (rfcLink) {
        headChildren.push(rfcLink);
      }
      ul.appendChild(
        domEl("li", { className: "issue-item" }, [
          domEl("div", { className: "issue-item-head" }, headChildren),
          domEl("div", {}, issue.message),
        ])
      );
    }
    inspectorContainer.appendChild(ul);
  } else {
    inspectorContainer.appendChild(
      domEl("p", { className: "panel-sub" }, "No SPF issues detected on this node.")
    );
  }
}

export function renderSpfGraph(spfReport, graphContainer, inspectorContainer) {
  graphContainer.replaceChildren();
  inspectorContainer.replaceChildren();

  if (!spfReport || !spfReport.tree) {
    graphContainer.appendChild(
      domEl(
        "p",
        { className: "panel-sub" },
        "No v=spf1 record found for this domain — SPF tree unavailable."
      )
    );
    return;
  }

  const root = buildVisualTree(spfReport.tree, 0);
  // Merge report-level issues (e.g. LOOKUP_LIMIT_EXCEEDED, MISSING_MX_PROVIDER_IN_SPF)
  // onto the root node so both the SVG box color and the inspector reflect them.
  const seenIssues = new Set(root.issues.map((i) => `${i.code}::${i.message}`));
  for (const issue of spfReport.issues || []) {
    const key = `${issue.code}::${issue.message}`;
    if (!seenIssues.has(key)) {
      seenIssues.add(key);
      root.issues.push(issue);
    }
  }
  const rootHasErr = root.issues.some((i) => i.severity === "error");
  const rootHasWarn = root.issues.some((i) => i.severity === "warn");
  root.status = rootHasErr ? "error" : rootHasWarn ? "warn" : "ok";

  const totalLeaves = measureSubtreeLeaves(root);
  const nodes = [];
  const edges = [];
  assignPositions(root, 0, nodes, edges);

  const maxDepth = nodes.reduce((acc, n) => Math.max(acc, n.depth), 0);
  const width = PAD_X * 2 + (maxDepth + 1) * NODE_W + maxDepth * H_GAP;
  const height = PAD_Y * 2 + totalLeaves * NODE_H + Math.max(0, totalLeaves - 1) * V_GAP;

  const svg = svgEl("svg", {
    role: "img",
    "aria-label": `Interactive SPF lookup tree for ${spfReport.tree.domain}`,
    viewBox: `0 0 ${width} ${height}`,
    width,
    height,
  });
  svg.appendChild(svgEl("title", {}, `SPF lookup tree for ${spfReport.tree.domain}`));

  const edgesGroup = svgEl("g", { class: "spf-edges" });
  for (const edge of edges) {
    const x1 = edge.from.x + NODE_W;
    const y1 = edge.from.y + NODE_H / 2;
    const x2 = edge.to.x;
    const y2 = edge.to.y + NODE_H / 2;
    const mx = (x1 + x2) / 2;
    const edgeStatus = edge.to.isDead ? "dead" : edge.to.status;

    edgesGroup.appendChild(
      svgEl("path", {
        class: `spf-edge spf-edge--${edgeStatus}`,
        d: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`,
      })
    );
  }
  svg.appendChild(edgesGroup);

  const nodeElements = new Map();
  const selectNode = (targetNode) => {
    for (const [id, g] of nodeElements.entries()) {
      g.classList.toggle("spf-node--selected", id === targetNode.id);
    }
    renderInspector(targetNode, inspectorContainer);
  };

  const nodesGroup = svgEl("g", { class: "spf-nodes" });
  for (const node of nodes) {
    const statusClass = node.isDead ? "spf-node--dead" : `spf-node--${node.status}`;
    const g = svgEl("g", {
      class: `spf-node ${statusClass}`,
      transform: `translate(${node.x}, ${node.y})`,
      tabindex: "0",
      role: "button",
      "aria-label": `${node.domain}, ${
        node.isDead ? "unreachable after all" : `${node.lookupCost} lookups`
      }`,
    });

    g.appendChild(
      svgEl("rect", {
        x: 0,
        y: 0,
        width: NODE_W,
        height: NODE_H,
        rx: 7,
        ry: 7,
      })
    );

    const titleAttrs = {
      x: 12,
      y: 25,
      fill: node.isDead ? "#ff9e9e" : "#e6efe9",
      "font-family": "Fira Code, monospace",
      "font-size": "12",
      "font-weight": "600",
    };
    if (node.isDead) {
      titleAttrs["text-decoration"] = "line-through";
    }
    g.appendChild(svgEl("text", titleAttrs, truncateLabel(node.domain, 32)));

    const subtitle = node.isDead
      ? "UNREACHABLE (after -all)"
      : `cost: +${node.lookupCost} · ${node.mechanisms.length} mech`;
    g.appendChild(
      svgEl(
        "text",
        {
          x: 12,
          y: 46,
          fill: node.isDead
            ? "#ff4d4d"
            : node.status === "error"
            ? "#ff4d4d"
            : node.status === "warn"
            ? "#ffb000"
            : "#00ff41",
          "font-family": "Fira Code, monospace",
          "font-size": "11",
        },
        subtitle
      )
    );

    g.addEventListener("click", () => selectNode(node));
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        selectNode(node);
      } else if (e.key === " ") {
        e.preventDefault();
      }
    });
    g.addEventListener("keyup", (e) => {
      if (e.key === " ") {
        selectNode(node);
      }
    });

    nodeElements.set(node.id, g);
    nodesGroup.appendChild(g);
  }
  svg.appendChild(nodesGroup);
  graphContainer.appendChild(svg);

  selectNode(root);
}
