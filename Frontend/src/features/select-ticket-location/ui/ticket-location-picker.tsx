"use client";

import { useEffect, useRef, useState } from "react";
import "leaflet/dist/leaflet.css";

export type TicketLocation = {
  address: string;
  latitude: number;
  longitude: number;
};

type Suggestion = TicketLocation & { id: string };
type Props = {
  value?: TicketLocation;
  onChange: (location: TicketLocation | undefined) => void;
};

const defaultLocation: TicketLocation = {
  address: "Москва",
  latitude: 55.751244,
  longitude: 37.618423,
};

export function TicketLocationPicker({ value, onChange }: Props) {
  const mapRoot = useRef<HTMLDivElement>(null);
  const selectedLocation = useRef(value);
  const changeLocation = useRef(onChange);
  const [mode, setMode] = useState<"address" | "map">("address");
  const [query, setQuery] = useState(value?.address || "");
  const [suggestions, setSuggestions] = useState<Suggestion[]>([]);
  const [searchState, setSearchState] = useState<"idle" | "loading" | "empty" | "unavailable">("idle");

  useEffect(() => {
    selectedLocation.current = value;
    changeLocation.current = onChange;
  }, [value, onChange]);

  useEffect(() => {
    if (
      mode !== "address" ||
      query.trim().length < 3 ||
      query === value?.address
    ) {
      return;
    }

    const controller = new AbortController();
    const timer = window.setTimeout(async () => {
      setSearchState("loading");
      try {
        const response = await fetch(
          `/api/geocode?q=${encodeURIComponent(query)}`,
          {
            signal: controller.signal,
          },
        );
        const payload = (await response.json()) as {
          suggestions?: Suggestion[];
          enabled?: boolean;
        };

        if (controller.signal.aborted) return;

        const list = response.ok ? payload.suggestions || [] : [];
        setSuggestions(list);
        setSearchState(!response.ok || payload.enabled === false ? "unavailable" : list.length ? "idle" : "empty");
      } catch {
        if (!controller.signal.aborted) {
          setSuggestions([]);
          setSearchState("unavailable");
        }
      }
    }, 350);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [mode, query, value?.address]);

  useEffect(() => {
    if (mode !== "map" || !mapRoot.current) return;

    let disposed = false;
    let map: import("leaflet").Map | undefined;
    let invalidateTimer: number | undefined;
    void import("leaflet").then((leaflet) => {
      if (disposed || !mapRoot.current) return;

      const location = selectedLocation.current || defaultLocation;
      map = leaflet
        .map(mapRoot.current, {
          zoomAnimation: false,
          fadeAnimation: false,
          markerZoomAnimation: false,
        })
        .setView([location.latitude, location.longitude], 13);
      leaflet
        .tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
          attribution: "© OpenStreetMap contributors",
          maxZoom: 19,
        })
        .addTo(map);

      const marker = leaflet
        .marker([location.latitude, location.longitude], {
          icon: leaflet.divIcon({
            className: "ticket-location-marker",
            html: "<span></span>",
            iconSize: [26, 34],
            iconAnchor: [13, 34],
          }),
        })
        .addTo(map);
      map.on("click", (event: import("leaflet").LeafletMouseEvent) => {
        marker.setLatLng(event.latlng);
        const next = {
          address: `Точка на карте: ${event.latlng.lat.toFixed(6)}, ${event.latlng.lng.toFixed(6)}`,
          latitude: event.latlng.lat,
          longitude: event.latlng.lng,
        };
        setQuery(next.address);
        changeLocation.current(next);
      });
      invalidateTimer = window.setTimeout(() => {
        if (!disposed) map?.invalidateSize();
      }, 50);
    });

    return () => {
      disposed = true;
      if (invalidateTimer !== undefined) window.clearTimeout(invalidateTimer);
      map?.stop();
      map?.off();
      map?.remove();
    };
  }, [mode]);

  function select(suggestion: Suggestion) {
    const next = {
      address: suggestion.address,
      latitude: suggestion.latitude,
      longitude: suggestion.longitude,
    };
    setQuery(next.address);
    setSearchState("idle");
    setSuggestions([]);
    onChange(next);
  }

  return (
    <div className="ticket-location wide">
      <div
        className="location-mode"
        role="group"
        aria-label="Способ выбора места"
      >
        <button
          type="button"
          className={mode === "address" ? "active" : ""}
          onClick={() => {
            setSuggestions([]);
            setSearchState("idle");
            setMode("address");
          }}
        >
          Найти адрес
        </button>
        <button
          type="button"
          className={mode === "map" ? "active" : ""}
          onClick={() => {
            setSuggestions([]);
            setSearchState("idle");
            setMode("map");
          }}
        >
          Указать на карте
        </button>
      </div>
      {mode === "address" ? (
        <label>
          Адрес
          <input
            value={query}
            maxLength={256}
            onChange={(event) => {
              if (value && event.target.value !== value.address) onChange(undefined);
              setQuery(event.target.value);
              setSearchState("idle");
              setSuggestions([]);
            }}
            placeholder="Начните вводить улицу и дом"
            autoComplete="off"
          />
          {searchState === "loading" && <small>Ищем адрес…</small>}
          {searchState === "unavailable" && <small>Поиск адреса недоступен. Нажмите «Указать на карте».</small>}
          {searchState === "empty" && <small>Адрес не найден. Уточните запрос или укажите место на карте.</small>}
          {suggestions.length > 0 && (
            <div className="address-suggestions">
              {suggestions.map((suggestion) => (
                <button
                  type="button"
                  key={suggestion.id}
                  onClick={() => select(suggestion)}
                >
                  {suggestion.address}
                </button>
              ))}
            </div>
          )}
        </label>
      ) : (
        <>
          <p>Нажмите на нужное место. Координаты сохранятся автоматически.</p>
          <div className="ticket-location-map" ref={mapRoot} />
        </>
      )}
      {value && (
        <div className="selected-location">
          <b>Выбрано:</b> {value.address}
        </div>
      )}
    </div>
  );
}
