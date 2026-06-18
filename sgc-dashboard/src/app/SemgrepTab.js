

"use client";

import { useState, useEffect } from "react";
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

export default function SemgrepTab({ repoInput }) {
  const [data, setData] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(false);
  const [localRepo, setLocalRepo] = useState(repoInput || "");

  // ================= LOAD SAVED STATE =================
  useEffect(() => {
    const saved = localStorage.getItem("semgrep_state");
    if (saved) {
      const parsed = JSON.parse(saved);
      setData(parsed.data || null);
      setMetrics(parsed.metrics || null);
      setLocalRepo(parsed.repo || "");
    }
  }, []);

  const extractRepo = (url) => {
    try {
      const parts = url.replace("https://github.com/", "").split("/");
      return `${parts[0]}/${parts[1]}`;
    } catch {
      return "";
    }
  };

  const runSemgrepScan = async () => {
    if (!localRepo) return;

    setLoading(true);

    const repoFullName = extractRepo(localRepo);

    const res = await fetch("http://127.0.0.1:8001/semgrep-scan", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repository: {
          full_name: repoFullName,
          clone_url: localRepo,
        },
      }),
    });

    const result = await res.json();

    const formattedData = {
      semgrep_results: result.semgrep_report?.results || [],
      semgrep_markdown: result.semgrep_markdown,
    };

    const formattedMetrics = {
      total_issues: result.semgrep_total,
      high: (result.semgrep_report?.results || []).filter(
        (i) => i?.extra?.severity === "ERROR"
      ).length,
    };

    setData(formattedData);
    setMetrics(formattedMetrics);

    localStorage.setItem(
      "semgrep_state",
      JSON.stringify({
        data: formattedData,
        metrics: formattedMetrics,
        repo: localRepo,
      })
    );

    setLoading(false);
  };

  // ================= FILE DISTRIBUTION =================
  const fileData = (() => {
    if (!data?.semgrep_results) return [];

    const counts = {};

    data.semgrep_results.forEach((issue) => {
      const file = issue.path || "Unknown";
      counts[file] = (counts[file] || 0) + 1;
    });

    let entries = Object.entries(counts).map(([name, value]) => ({
      name,
      value,
    }));

    entries.sort((a, b) => b.value - a.value);

    if (entries.length > 6) {
      const top = entries.slice(0, 6);
      const rest = entries.slice(6);
      const otherSum = rest.reduce((acc, item) => acc + item.value, 0);
      return [...top, { name: "Other", value: otherSum }];
    }

    return entries;
  })();

  // ================= SEVERITY =================
  const severityData = (() => {
    if (!data?.semgrep_results) return [];

    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };

    data.semgrep_results.forEach((issue) => {
      const sev = issue?.extra?.severity?.toUpperCase() || "LOW";

      if (sev === "ERROR") counts.HIGH++;
      else if (sev === "WARNING") counts.MEDIUM++;
      else counts.LOW++;
    });

    return [
      { name: "HIGH", value: counts.HIGH },
      { name: "MEDIUM", value: counts.MEDIUM },
      { name: "LOW", value: counts.LOW },
    ];
  })();

  const FILE_COLORS = [
    "#8b5cf6",
    "#06b6d4",
    "#f59e0b",
    "#10b981",
    "#ef4444",
    "#3b82f6",
  ];

  const SEVERITY_COLORS = ["#ef4444", "#f59e0b", "#10b981"];

  // ================= TABLE =================
  const tableComponents = {
    table: ({ children }) => (
      <table className="w-full border-collapse text-xs">{children}</table>
    ),
    thead: ({ children }) => (
      <thead className="bg-[#1f2937] text-gray-300">{children}</thead>
    ),
    th: ({ children }) => (
      <th className="px-3 py-2 text-left border-b border-gray-700 text-xs">
        {children}
      </th>
    ),
    td: ({ children }) => (
      <td className="px-3 py-2 border-b border-gray-800 text-xs">
        {children}
      </td>
    ),
    tr: ({ children, index }) => (
      <tr className={index % 2 === 0 ? "bg-[#0f172a]" : "bg-[#020617]"}>
        {children}
      </tr>
    ),
  };

  return (
    <>
      {/* ================= TOP (MATCHES SCA PERFECTLY) ================= */}
      <div className="flex justify-between items-start mb-12">

        {/* LEFT SIDE */}
        <div className="flex flex-col gap-6">

          <div>
            <h1 className="text-4xl font-bold mb-2">
              SGC Gatekeeper
            </h1>
            <p className="text-gray-400">
              Full-Fidelity Security Intelligence Dashboard
            </p>
          </div>

          <input
            type="text"
            placeholder="Paste GitHub repo URL"
            value={localRepo}
            onChange={(e) => setLocalRepo(e.target.value)}
            className="w-[400px] px-4 py-3 rounded-xl bg-[#111827] border border-gray-700"
          />

          <button
            onClick={runSemgrepScan}
            className="w-fit bg-blue-600 hover:bg-blue-700 px-8 py-3 rounded-xl font-semibold shadow-lg"
          >
            {loading ? "Running SAST Scan..." : "Run SAST Scan"}
          </button>

        </div>

        {/* RIGHT SIDE (CHARTS ALIGNED LIKE SCA) */}
        {data && (
          <div className="flex gap-6">

            <div className="bg-[#111827] p-6 rounded-xl w-[320px]">
              <h3 className="text-lg font-semibold mb-1">
                Issues by File
              </h3>

              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={fileData}
                    dataKey="value"
                    innerRadius={60}
                    outerRadius={90}
                  >
                    {fileData.map((e, i) => (
                      <Cell key={i} fill={FILE_COLORS[i % FILE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>

            <div className="bg-[#111827] p-6 rounded-xl w-[320px]">
              <h3 className="text-lg font-semibold mb-1">
                Severity Breakdown
              </h3>

              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    innerRadius={60}
                    outerRadius={90}
                  >
                    {severityData.map((e, i) => (
                      <Cell key={i} fill={SEVERITY_COLORS[i]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>

          </div>
        )}
      </div>

      {/* ================= METRICS ================= */}
      {metrics && (
        <div className="grid grid-cols-3 gap-6 mb-12">

          <div className="bg-gradient-to-r from-red-600 to-red-800 p-6 rounded-xl">
            <p>Problems Found</p>
            <h2 className="text-3xl font-bold">
              {metrics.total_issues}
            </h2>
          </div>

          <div className="bg-gradient-to-r from-yellow-500 to-orange-600 p-6 rounded-xl">
            <p>High Severity</p>
            <h2 className="text-3xl font-bold">
              {metrics.high || 0}
            </h2>
          </div>

          <div className="bg-gradient-to-r from-indigo-600 to-blue-700 p-6 rounded-xl">
            <p>Files Affected</p>
            <h2 className="text-3xl font-bold">
              {fileData.length}
            </h2>
          </div>

        </div>
      )}

      {/* ================= REPORT ================= */}
      {data?.semgrep_markdown && (
        <div className="bg-[#111827] p-6 rounded-xl">
          <h2 className="text-xl font-semibold mb-6">
            🧠 Semgrep Forensic Report
          </h2>

          <ReactMarkdown
            remarkPlugins={[remarkGfm]}
            components={tableComponents}
          >
            {data.semgrep_markdown}
          </ReactMarkdown>
        </div>
      )}
    </>
  );
}