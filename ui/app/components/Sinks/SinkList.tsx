"use client";

import { useCallback, useEffect, useState } from "react";
import AddSink from "./AddSink";
import { SinkCatalog, SinkCategory, fetchSinkCatalog, sinkLabel } from "./catalog";

interface SavedSink {
  id: string;
  name: string;
  sinktype?: string;
  product?: string | null;
}

const NOUN: Record<SinkCategory, { one: string; title: string }> = {
  destinations: { one: "destination", title: "Destinations" },
  notifications: { one: "notification", title: "Notifications" },
};

/** The Destinations or Notifications tab: the saved sinks, and the add modal. */
export default function SinkList({ category }: { category: SinkCategory }) {
  const { one, title } = NOUN[category];
  const [sinks, setSinks] = useState<SavedSink[]>([]);
  const [catalog, setCatalog] = useState<SinkCatalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);

  const load = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/${category}`);
      if (!response.ok) {
        throw new Error(`Failed to fetch ${category}: ${response.status} ${response.statusText} - ${await response.text()}`);
      }
      const data = await response.json();
      if (!Array.isArray(data)) throw new Error(`Unexpected ${category} response`);
      setSinks(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  }, [category]);

  useEffect(() => {
    load();
    // The labels come from the catalog; the list works without it.
    fetchSinkCatalog(category).then(setCatalog).catch(() => setCatalog(null));
  }, [load, category]);

  const remove = async (id: string) => {
    if (!confirm(`Are you sure you want to remove this ${one}?`)) return;
    try {
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/${category}/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      if (!response.ok) throw new Error(`Failed to delete ${one}`);
      setSinks(sinks.filter((s) => s.id !== id));
    } catch (err) {
      alert(`Failed to delete ${one}: ${err instanceof Error ? err.message : "Unknown error"}`);
    }
  };

  if (loading) {
    return (
      <div className="loading-container">
        <div className="loading-text">Loading {category}...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="error-container">
        <div className="error-text">Error: {error}</div>
      </div>
    );
  }

  return (
    <div className="flex-col-full">
      <div className="panel flex-between">
        <h2 className="heading-section">{title}</h2>
        <div className="flex gap-2">
          <button onClick={() => setShowAddModal(true)} className="btn-primary">
            Add {one[0].toUpperCase() + one.slice(1)}
          </button>
          <button onClick={load} className="btn-secondary">
            Refresh
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        {sinks.length === 0 ? (
          <div className="empty-state">No {category} configured</div>
        ) : (
          <div className="space-y-3">
            {sinks.map((sink) => (
              <div key={sink.id} className="card-bordered">
                <div className="flex flex-col gap-3">
                  <div className="flex-between">
                    <div className="text-xs font-medium text-gray-500 uppercase tracking-wide">
                      {sinkLabel(sink, catalog)}
                    </div>
                    <button
                      onClick={() => remove(sink.id)}
                      className="text-xs text-red-600 hover:text-red-700 font-medium"
                    >
                      Remove
                    </button>
                  </div>
                  <div>
                    <div className="font-medium text-gray-900">{sink.name}</div>
                    <div className="text-sm text-gray-500 font-mono mt-1">{sink.id}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <AddSink category={category} isOpen={showAddModal} onClose={() => setShowAddModal(false)} onAdded={load} />
    </div>
  );
}
