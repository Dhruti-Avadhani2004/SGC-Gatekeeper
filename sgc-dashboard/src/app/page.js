"use client";

import { useState } from "react";
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import SemgrepTab from "./SemgrepTab.js";

export default function Home() {
  const [data, setData] = useState(null);
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(false);
  const [repoInput, setRepoInput] = useState("");
  const [activeTab, setActiveTab] = useState("sca");

  const extractRepo = (url) => {
    try {
      const parts = url.replace("https://github.com/", "").split("/");
      return `${parts[0]}/${parts[1]}`;
    } catch {
      return "";
    }
  };

  const runScan = async () => {
    if (!repoInput) return;

    setLoading(true);

    const repoFullName = extractRepo(repoInput);

    const res = await fetch("http://127.0.0.1:8000/webhook", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        repository: {
          full_name: repoFullName,
          clone_url: repoInput,
        },
      }),
    });

    const result = await res.json();
    setData(result);

    const metricsRes = await fetch("http://127.0.0.1:8000/metrics");
    const metricsData = await metricsRes.json();
    setMetrics(metricsData);

    setLoading(false);
  };

  // ================= CHART DATA =================
  const chartData = metrics
    ? [
        { name: "Gitleaks", value: metrics.gitleaks_total },
        { name: "Trivy", value: metrics.trivy_unique_packages },
      ]
    : [];

  const COLORS = ["#6366f1", "#ef4444"];

  const totalVulns = metrics
    ? metrics.gitleaks_total + metrics.trivy_unique_packages
    : 0;

  // ================= PACKAGE DATA =================
  const packageData = (() => {
    if (!data?.trivy_full_report?.Results) return [];

    const counts = {};

    data.trivy_full_report.Results.forEach((result) => {
      result.Vulnerabilities?.forEach((vuln) => {
        const pkg = vuln.PkgName || "Unknown";
        counts[pkg] = (counts[pkg] || 0) + 1;
      });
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

  const PACKAGE_COLORS = [
    "#8b5cf6",
    "#06b6d4",
    "#f59e0b",
    "#10b981",
    "#ef4444",
    "#3b82f6",
    "#a855f7",
  ];

  // ================= TABLE STYLING =================
  const tableComponents = {
    table: ({ children }) => (
      <table className="w-full border-collapse text-xs">{children}</table>
    ),
    thead: ({ children }) => (
      <thead className="bg-[#1f2937] text-gray-300">{children}</thead>
    ),
    th: ({ children }) => (
      <th className="px-3 py-2 text-left font-medium border-b border-gray-700 text-xs">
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
    <main className="min-h-screen bg-[#0b1220] text-white p-10">

      {/* ================= TABS ================= */}
      <div className="flex gap-2 mb-10 border-b border-[#1f2937] pb-3">
        <button
          onClick={() => setActiveTab("sca")}
          className={`px-4 py-1 text-sm tracking-wide bg-transparent border border-[#1f2937] rounded-md transition-all duration-200 hover:text-white hover:border-gray-400 hover:shadow-[0_0_10px_rgba(255,255,255,0.15)] ${
            activeTab === "sca"
              ? "text-white border-gray-400 shadow-[0_0_12px_rgba(255,255,255,0.2)]"
              : "text-gray-400"
          }`}
        >
          SCA
        </button>

        <button
          onClick={() => setActiveTab("sast")}
          className={`px-4 py-1 text-sm tracking-wide bg-transparent border border-[#1f2937] rounded-md transition-all duration-200 hover:text-white hover:border-gray-400 hover:shadow-[0_0_10px_rgba(255,255,255,0.15)] ${
            activeTab === "sast"
              ? "text-white border-gray-400 shadow-[0_0_12px_rgba(255,255,255,0.2)]"
              : "text-gray-400"
          }`}
        >
          SAST
        </button>
      </div>

      {/* ================= SCA TAB ================= */}
      {activeTab === "sca" && (
        <>
          <div className="flex justify-between items-start mb-12">

            {/* LEFT */}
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
                value={repoInput}
                onChange={(e) => setRepoInput(e.target.value)}
                className="w-[400px] px-4 py-3 rounded-xl bg-[#111827] border border-gray-700"
              />

              <button
                onClick={runScan}
                className="w-fit bg-blue-600 hover:bg-blue-700 px-8 py-3 rounded-xl font-semibold shadow-lg"
              >
                {loading ? "Scanning..." : "Run Scan"}
              </button>

            </div>

            {/* RIGHT CHARTS */}
            {metrics && (
              <div className="flex gap-6">

                <div className="bg-[#111827] p-6 rounded-xl w-[320px]">
                  <h3 className="text-lg font-semibold mb-1">
                    CVE Distribution by Package
                  </h3>

                  <ResponsiveContainer width="100%" height={220}>
                    <PieChart>
                      <Pie
                        data={packageData}
                        dataKey="value"
                        innerRadius={60}
                        outerRadius={90}
                      >
                        {packageData.map((e, i) => (
                          <Cell key={i} fill={PACKAGE_COLORS[i % PACKAGE_COLORS.length]} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                </div>

                <div className="bg-[#111827] p-6 rounded-xl w-[320px]">
                  <h3 className="text-lg font-semibold mb-1">
                    Threat Distribution
                  </h3>

                  <ResponsiveContainer width="100%" height={220}>
                    <PieChart>
                      <Pie
                        data={chartData}
                        dataKey="value"
                        innerRadius={60}
                        outerRadius={90}
                      >
                        {chartData.map((e, i) => (
                          <Cell key={i} fill={COLORS[i]} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                </div>

              </div>
            )}
          </div>

          {/* METRICS */}
          {metrics && (
            <div className="grid grid-cols-3 gap-6 mb-12">
              <div className="bg-gradient-to-r from-red-600 to-red-800 p-6 rounded-xl">
                <p>Risk Level</p>
                <h2 className="text-3xl font-bold">{data?.risk_level}</h2>
              </div>

              <div className="bg-gradient-to-r from-yellow-500 to-orange-600 p-6 rounded-xl">
                <p>Total Vulnerabilities</p>
                <h2 className="text-3xl font-bold">{totalVulns}</h2>
              </div>

              <div className="bg-gradient-to-r from-indigo-600 to-blue-700 p-6 rounded-xl">
                <p>Total CVEs</p>
                <h2 className="text-3xl font-bold">
                  {metrics.trivy_unique_cves}
                </h2>
              </div>
            </div>
          )}

          {/* REPORTS */}
          {data?.gitleaks_markdown && (
            <div className="bg-[#111827] p-6 rounded-xl mb-10">
              <h2 className="text-xl font-semibold mb-6">
                🔐 Gitleaks Forensic Report
              </h2>
              <ReactMarkdown remarkPlugins={[remarkGfm]} components={tableComponents}>
                {data.gitleaks_markdown}
              </ReactMarkdown>
            </div>
          )}

          {data?.trivy_markdown && (
            <div className="bg-[#111827] p-6 rounded-xl">
              <h2 className="text-xl font-semibold mb-6">
                🧨 Trivy Vulnerability Report
              </h2>
              <ReactMarkdown remarkPlugins={[remarkGfm]} components={tableComponents}>
                {data.trivy_markdown}
              </ReactMarkdown>
            </div>
          )}
        </>
      )}

      {/* ================= SAST TAB ================= */}
      {activeTab === "sast" && (
        <SemgrepTab repoInput={repoInput} />
      )}

    </main>
  );
}