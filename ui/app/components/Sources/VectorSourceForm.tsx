"use client";

import { Catalog, SourceSpec, Values } from "./catalog";
import { ObjectFields } from "./OptionField";

/** What the form edits for a Vector source from the catalog. */
export interface VectorSourceState {
  name: string;
  logsource: { vendor: string; product: string; service: string };
  vrl: string;
  options: Values;
}

export const emptyVectorSource = (): VectorSourceState => ({
  name: "",
  logsource: { vendor: "", product: "", service: "" },
  vrl: "",
  options: {},
});

interface VectorSourceFormProps {
  kind: string;
  spec: SourceSpec;
  catalog: Catalog;
  state: VectorSourceState;
  onChange: (state: VectorSourceState) => void;
}

/**
 * The form for any Vector source in the catalog: the source's own options,
 * from the catalog, and the parts that every StrIEM source needs (a name, the
 * Sigma logsource, and the VRL that maps the events to OCSF).
 */
export default function VectorSourceForm({ kind, spec, catalog, state, onChange }: VectorSourceFormProps) {
  const mixedOutputs = spec.outputs.some((o) => o !== "logs");
  const setLogsource = (key: keyof VectorSourceState["logsource"], value: string) =>
    onChange({ ...state, logsource: { ...state.logsource, [key]: value } });

  return (
    <div className="space-y-6">
      <div className="text-sm text-gray-600">
        {spec.description}
        <span className="block text-xs text-gray-400 mt-1 font-mono">Vector source type: {kind}</span>
      </div>

      {mixedOutputs && (
        <div className="p-3 bg-yellow-50 border border-yellow-200 rounded-md text-yellow-800 text-sm">
          This source can also send {spec.outputs.filter((o) => o !== "logs").join(" and ")}. StrIEM normalizes only
          log events to OCSF.
        </div>
      )}

      <div>
        <h3 className="text-lg font-medium text-gray-900 mb-4">{spec.title} Settings</h3>
        <ObjectFields
          schema={spec.options}
          values={state.options}
          onChange={(options) => onChange({ ...state, options })}
          catalog={catalog}
        />
      </div>

      <div>
        <h3 className="text-lg font-medium text-gray-900 mb-4">StrIEM</h3>
        <div className="space-y-4">
          <div>
            <label className="input-label">Display Name (optional)</label>
            <input
              type="text"
              value={state.name}
              onChange={(e) => onChange({ ...state, name: e.target.value })}
              className="input-base"
              placeholder={`My ${spec.title} source`}
            />
          </div>
          <div>
            <label className="input-label">OCSF Mapping (VRL) *</label>
            <textarea
              value={state.vrl}
              onChange={(e) => onChange({ ...state, vrl: e.target.value })}
              className="input-base font-mono text-sm min-h-[160px]"
              placeholder={`# Map each event to OCSF. "." is the event from the source.\n.class_uid = 6003\n.time = to_unix_timestamp(now(), unit: "milliseconds")`}
              required
            />
            <p className="text-xs text-gray-500 mt-1">
              The VRL runs on each event after it is tagged with the logsource below.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {(["vendor", "product", "service"] as const).map((key) => (
              <div key={key}>
                <label className="input-label capitalize">Logsource {key}</label>
                <input
                  type="text"
                  value={state.logsource[key]}
                  onChange={(e) => setLogsource(key, e.target.value)}
                  className="input-base"
                  placeholder={{ vendor: "e.g. paloalto", product: "e.g. firewall", service: "e.g. traffic" }[key]}
                />
              </div>
            ))}
          </div>
          <p className="text-xs text-gray-500">Optional Sigma logsource metadata, so detections can target these events.</p>
        </div>
      </div>
    </div>
  );
}
