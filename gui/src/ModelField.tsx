import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";
import type { ModelList } from "./api.generated";
import { hasList, listNote, matchListed, modelOptions, needsConfirm } from "./modelChoice";

/** The model of a role: a select over what the provider offers, or free text where no list
 *  exists (or the operator asks for it). The backend decides what may be saved; this only
 *  shows the choices and carries the operator's confirmation for a model no list can confirm. */
export function ModelField({
  title,
  provider,
  value,
  onChange,
  disabled,
  signedIn,
  allowDefault,
  placeholder,
  suggested,
  confirmed,
  onConfirm,
  askConfirm,
}: {
  title: string;
  provider: string;
  value: string;
  onChange: (next: string) => void;
  disabled: boolean;
  signedIn: boolean;
  allowDefault: boolean;
  placeholder: string;
  suggested: string[];
  confirmed: boolean;
  onConfirm: (next: boolean) => void;
  askConfirm: boolean; // the backend asked for the confirmation on the last save
}) {
  const [list, setList] = useState<ModelList | null>(null);
  const [loading, setLoading] = useState(false);
  const [manual, setManual] = useState(false);
  const shown = useRef(provider);
  shown.current = provider;

  const load = useCallback(
    async (refresh: boolean) => {
      if (!provider || !signedIn) return;
      setLoading(true);
      let next: ModelList;
      try {
        next = await api<ModelList>(
          `/assistant/models?provider=${encodeURIComponent(provider)}${refresh ? "&refresh=true" : ""}`,
        );
      } catch (err) {
        next = { provider, models: [], source: "unknown", checked_at: null, error: (err as Error).message };
      }
      if (shown.current === provider) {
        setList(next);
        setLoading(false);
      }
    },
    [provider, signedIn],
  );

  useEffect(() => {
    setList(null);
    setManual(false);
    void load(false);
  }, [load]);

  return (
    <ModelFieldView
      title={title}
      list={list}
      loading={loading}
      manual={manual}
      onManual={setManual}
      onRefresh={() => void load(true)}
      value={value}
      onChange={onChange}
      disabled={disabled}
      signedIn={signedIn}
      allowDefault={allowDefault}
      placeholder={placeholder}
      suggested={suggested}
      confirmed={confirmed}
      onConfirm={onConfirm}
      askConfirm={askConfirm}
    />
  );
}

/** What is drawn, given the list as it is known now. No state of its own. */
export function ModelFieldView({
  title,
  list,
  loading,
  manual,
  onManual,
  onRefresh,
  value,
  onChange,
  disabled,
  signedIn,
  allowDefault,
  placeholder,
  suggested,
  confirmed,
  onConfirm,
  askConfirm,
}: {
  title: string;
  list: ModelList | null;
  loading: boolean;
  manual: boolean;
  onManual: (next: boolean) => void;
  onRefresh: () => void;
  value: string;
  onChange: (next: string) => void;
  disabled: boolean;
  signedIn: boolean;
  allowDefault: boolean;
  placeholder: string;
  suggested: string[];
  confirmed: boolean;
  onConfirm: (next: boolean) => void;
  askConfirm: boolean;
}) {
  const listed = hasList(list);
  const choosing = listed && !manual;
  const typed = value.trim() !== "";
  const showConfirm = typed && (needsConfirm(list, value) || askConfirm);

  return (
    <div className="field model-field">
      <label>
        <span>{title}</span>
        {choosing ? (
          <select
            value={matchListed(list, value) ?? value.trim()}
            disabled={disabled}
            onChange={(e) => onChange(e.target.value)}
          >
            {modelOptions(list, value, allowDefault).map((option) => (
              <option key={option.value || "(default)"} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        ) : (
          <input
            type="text"
            value={value}
            disabled={disabled}
            placeholder={placeholder}
            onChange={(e) => onChange(e.target.value)}
          />
        )}
      </label>
      <div className="model-field-tools">
        {list && list.source !== "curated" && (
          <button type="button" className="ghost-btn" disabled={!signedIn || loading} onClick={onRefresh}>
            {loading ? "Reading…" : "Refresh list"}
          </button>
        )}
        {listed && (
          <button type="button" className="ghost-btn" disabled={disabled} onClick={() => onManual(!manual)}>
            {manual ? "Choose from the list" : "Enter a model id manually"}
          </button>
        )}
        <span className="muted">{listNote(list, loading)}</span>
      </div>
      {!listed && list && suggested.length > 0 && (
        <div className="chips">
          <span className="muted">Examples, not verified:</span>
          {suggested.map((model) => (
            <button key={model} type="button" disabled={disabled} onClick={() => onChange(model)}>
              {model}
            </button>
          ))}
        </div>
      )}
      {showConfirm && (
        <label className="model-field-confirm">
          <input type="checkbox" checked={confirmed} disabled={disabled} onChange={(e) => onConfirm(e.target.checked)} />
          <span>Save as an unverified model: no list can confirm this id, and a wrong one fails at the first run.</span>
        </label>
      )}
    </div>
  );
}
