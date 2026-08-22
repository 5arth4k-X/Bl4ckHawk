import { useEffect, useRef } from "react";
import * as d3 from "d3";

const SEVERITY_COLORS = {
  low: "#3DDC97",
  medium: "#FFD166",
  high: "#FF8C42",
  critical: "#FF4D4D",
};

const EDGE_COLOR_BY_KIND = {
  malware_family: "#FFB020",
  infrastructure: "#5AA9E6",
};

export default function CorrelationGraph({ nodes, edges, width = 640, height = 440 }) {
  const svgRef = useRef(null);

  useEffect(() => {
    if (!nodes?.length) return;

    const svg = d3.select(svgRef.current);
    svg.selectAll("*").remove();

    // d3's force simulation mutates node/edge objects in place, so work
    // off copies rather than the props directly.
    const nodeData = nodes.map((n) => ({ ...n }));
    const linkData = edges.map((e) => ({ source: e.source, target: e.target, via: e.via, kind: e.kind, common: e.common }));

    const simulation = d3
      .forceSimulation(nodeData)
      .force("link", d3.forceLink(linkData).id((d) => d.id).distance(110).strength(0.4))
      .force("charge", d3.forceManyBody().strength(-260))
      .force("center", d3.forceCenter(width / 2, height / 2))
      .force("collide", d3.forceCollide(34));

    const link = svg
      .append("g")
      .selectAll("line")
      .data(linkData)
      .join("line")
      .attr("stroke", (d) => EDGE_COLOR_BY_KIND[d.kind] || "#232D38")
      .attr("stroke-opacity", (d) => (d.common ? 0.35 : 0.9))
      .attr("stroke-dasharray", (d) => (d.common ? "3,3" : null))
      .attr("stroke-width", 1.5);

    const linkLabel = svg
      .append("g")
      .selectAll("text")
      .data(linkData)
      .join("text")
      .attr("font-size", 9)
      .attr("font-family", "Saira, sans-serif")
      .attr("fill", "#7C8896")
      .text((d) => d.via);

    const node = svg
      .append("g")
      .selectAll("circle")
      .data(nodeData)
      .join("circle")
      .attr("r", 16)
      .attr("fill", "#131A22")
      .attr("stroke", (d) => SEVERITY_COLORS[d.severity] || "#7C8896")
      .attr("stroke-width", 2.5)
      .call(
        d3
          .drag()
          .on("start", (event, d) => {
            if (!event.active) simulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
          })
          .on("drag", (event, d) => {
            d.fx = event.x;
            d.fy = event.y;
          })
          .on("end", (event, d) => {
            if (!event.active) simulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
          })
      );

    const label = svg
      .append("g")
      .selectAll("text")
      .data(nodeData)
      .join("text")
      .attr("font-size", 9)
      .attr("font-family", "Saira, sans-serif")
      .attr("fill", "#E8EDF2")
      .attr("text-anchor", "middle")
      .attr("dy", 30)
      .text((d) => (d.id.length > 18 ? d.id.slice(0, 16) + "…" : d.id));

    simulation.on("tick", () => {
      link
        .attr("x1", (d) => d.source.x)
        .attr("y1", (d) => d.source.y)
        .attr("x2", (d) => d.target.x)
        .attr("y2", (d) => d.target.y);

      linkLabel
        .attr("x", (d) => (d.source.x + d.target.x) / 2)
        .attr("y", (d) => (d.source.y + d.target.y) / 2);

      node.attr("cx", (d) => d.x).attr("cy", (d) => d.y);
      label.attr("x", (d) => d.x).attr("y", (d) => d.y);
    });

    return () => simulation.stop();
  }, [nodes, edges, width, height]);

  if (!nodes?.length) {
    return <p className="text-inkmuted text-sm">No correlations found — try a different set of indicators.</p>;
  }

  return <svg ref={svgRef} width={width} height={height} className="w-full" viewBox={`0 0 ${width} ${height}`} />;
}
