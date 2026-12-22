import { useCallback, useEffect, useRef, useState } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import { 
  MapPin, 
  Copy, 
  Check, 
  ExternalLink, 
  Crosshair,
  Layers,
  Globe2,
  Maximize2,
  Minimize2,
  Map as MapIcon,
  ZoomIn,
  ZoomOut
} from 'lucide-react';
import { pick, type Lang } from '../i18n';

interface InteractiveMapProps {
  latitude: number | null;
  longitude: number | null;
  locationLabel: string;
  ip: string;
  country: string;
  city: string;
  domain?: string;
  lang?: Lang;
}

type MapProviderMode = 'leaflet' | 'google';
type TileSource = 'osm' | 'osm_hot' | 'opentopo' | 'esri_street' | 'satellite';

const TILE_LAYERS: Record<TileSource, { name: string; tag: string; url: string; attribution: string; maxZoom: number; subdomains?: string }> = {
  osm: {
    name: 'OpenStreetMap',
    tag: 'Classic',
    url: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors',
    maxZoom: 19,
  },
  osm_hot: {
    name: 'Humanitarian OSM',
    tag: 'Vibrant Colors',
    url: 'https://{s}.tile.openstreetmap.fr/hot/{z}/{x}/{y}.png',
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors, Tiles by <a href="https://www.hotosm.org/" target="_blank" rel="noopener">HOT</a>',
    maxZoom: 19,
    subdomains: 'abc',
  },
  opentopo: {
    name: 'OpenTopoMap',
    tag: 'Topographic & Relief',
    url: 'https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png',
    attribution: 'Map data &copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a>, SRTM | Map style &copy; <a href="https://opentopomap.org" target="_blank" rel="noopener">OpenTopoMap</a>',
    maxZoom: 17,
    subdomains: 'abc',
  },
  esri_street: {
    name: 'World Street Map',
    tag: 'Detailed Urban',
    url: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}',
    attribution: '&copy; Esri, DeLorme, NAVTEQ',
    maxZoom: 19,
  },
  satellite: {
    name: 'Satellite Imagery',
    tag: 'Aerial Photography',
    url: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
    attribution: '&copy; Esri, Maxar, Earthstar Geographics',
    maxZoom: 18,
  },
};

function escapeHtml(value: string) {
  return value.replace(/[&<>"']/g, character => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]!);
}

export function InteractiveMap({
  latitude,
  longitude,
  locationLabel,
  ip,
  country,
  city,
  domain,
  lang = 'en',
}: InteractiveMapProps) {
  const Tx = (en: string, bn: string) => pick(lang, en, bn);
  const mapWrapperRef = useRef<HTMLDivElement>(null);
  const mapContainerRef = useRef<HTMLDivElement>(null);
  const mapInstanceRef = useRef<L.Map | null>(null);
  const tileLayerRef = useRef<L.TileLayer | null>(null);
  const markerRef = useRef<L.Marker | null>(null);
  const tileFallbackRef = useRef(false);

  const [mapMode, setMapMode] = useState<MapProviderMode>('leaflet');
  const [activeTile, setActiveTile] = useState<TileSource>('osm');
  const [isLayerMenuOpen, setIsLayerMenuOpen] = useState(false);
  const [copiedCoords, setCopiedCoords] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const lat = latitude === null || latitude === undefined ? NaN : Number(latitude);
  const lng = longitude === null || longitude === undefined ? NaN : Number(longitude);
  const hasValidCoords = Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180 && !(lat === 0 && lng === 0);

  const createPinIcon = useCallback(() => L.divIcon({
    className: 'custom-map-marker',
    html: `
      <div style="position: relative; width: 38px; height: 48px; display: flex; align-items: center; justify-content: center;">
        <div style="position: absolute; bottom: 0; left: 50%; transform: translateX(-50%); width: 28px; height: 12px; background: rgba(236, 72, 153, 0.35); box-shadow: 0 0 18px rgba(236,72,153,.65); border-radius: 50%; animation: ping 1.8s cubic-bezier(0, 0, 0.2, 1) infinite;"></div>
        <div style="position: absolute; bottom: 1px; left: 50%; transform: translateX(-50%); width: 14px; height: 6px; background: rgba(15, 23, 42, 0.35); border-radius: 50%; filter: blur(1.5px);"></div>
        <svg style="position: absolute; top: 0; left: 0; filter: drop-shadow(0 4px 10px rgba(168,85,247,0.55));" width="38" height="46" viewBox="0 0 38 46" fill="none" xmlns="http://www.w3.org/2000/svg">
          <path d="M19 0C8.50659 0 0 8.50659 0 19C0 31.5 19 46 19 46C19 46 38 31.5 38 19C38 8.50659 29.4934 0 19 0Z" fill="url(#pinGradient)"/>
          <circle cx="19" cy="18" r="7.5" fill="#FFFFFF"/><circle cx="19" cy="18" r="3.5" fill="#8B5CF6"/>
          <defs><linearGradient id="pinGradient" x1="0" y1="0" x2="38" y2="46" gradientUnits="userSpaceOnUse"><stop stop-color="#06B6D4"/><stop offset=".55" stop-color="#8B5CF6"/><stop offset="1" stop-color="#EC4899"/></linearGradient></defs>
        </svg>
      </div>
    `,
    iconSize: [38, 48],
    iconAnchor: [19, 46],
    popupAnchor: [0, -42],
  }), []);

  const createPopupContent = useCallback(() => {
    const safeCity = escapeHtml(city || '');
    const safeCountry = escapeHtml(country);
    const safeIp = escapeHtml(ip);
    const safeDomain = domain ? escapeHtml(domain) : '';
    const targetTitle = safeDomain ? `${safeDomain} (${safeCity || 'Host'})` : (safeCity || 'Location');
    const gmapsLink = `https://www.google.com/maps/search/?api=1&query=${lat},${lng}`;
    return `
      <div style="font-family: inherit; font-size: 13px; line-height: 1.5; color: inherit; width: min(190px, calc(100vw - 148px)); box-sizing: border-box; overflow-wrap: anywhere;">
        <div style="display: flex; align-items: center; gap: 6px; margin-bottom: 4px;"><span style="display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #2563eb;"></span><strong style="color: #2563eb; font-size: 14px; font-weight: 700;">${targetTitle}</strong></div>
        <div style="opacity: .75; font-weight: 500; font-size: 12px; margin-bottom: 6px;">${safeCity ? `${safeCity}, ` : ''}${safeCountry}</div>
        <div style="background: rgba(100,116,139,.12); border: 1px solid rgba(100,116,139,.35); border-radius: 8px; padding: 6px 8px; font-family: monospace; font-size: 11px; color: #475569; display: flex; flex-direction: column; gap: 3px;"><div><span style="opacity:.7">IP:</span> <b>${safeIp}</b></div><div><span style="opacity:.7">${lang === 'bn' ? 'স্থানাঙ্ক' : 'Coords'}:</span> ${lat.toFixed(5)}, ${lng.toFixed(5)}</div></div>
        <div style="margin-top: 8px; text-align: right;"><a href="${gmapsLink}" target="_blank" rel="noopener noreferrer" style="color: #2563eb; text-decoration: none; font-size: 11px; font-weight: 600;">${lang === 'bn' ? 'Google Maps-এ খুলুন' : 'Open in Google Maps'} &rarr;</a></div>
      </div>
    `;
  }, [lat, lng, city, country, ip, domain, lang]);

  // Initialize and update Leaflet Map
  useEffect(() => {
    if (mapMode !== 'leaflet') return;
    if (!mapContainerRef.current || !hasValidCoords) {
      mapInstanceRef.current?.remove();
      mapInstanceRef.current = null;
      tileLayerRef.current = null;
      markerRef.current = null;
      return;
    }

    if (!mapInstanceRef.current) {
      // Create new Leaflet instance
      const map = L.map(mapContainerRef.current, {
        center: [lat, lng],
        zoom: 12,
        zoomControl: false, // custom or default placed neatly
        scrollWheelZoom: true,
      });

      // Add tile layer (with one-shot fallback if the tile host fails)
      const layerConfig = TILE_LAYERS[activeTile];
      const tileLayer = L.tileLayer(layerConfig.url, {
        attribution: layerConfig.attribution,
        maxZoom: layerConfig.maxZoom,
        subdomains: layerConfig.subdomains || 'abc',
      }).addTo(map);
      tileLayer.on('tileerror', () => {
        if (!tileFallbackRef.current && activeTile === 'osm') {
          tileFallbackRef.current = true;
          setActiveTile('esri_street');
        }
      });

      tileLayerRef.current = tileLayer;

      const marker = L.marker([lat, lng], {
        icon: createPinIcon(),
        title: `${city || Tx('Location', 'অবস্থান')}, ${country} — ${ip}`,
        alt: `${city || Tx('Location', 'অবস্থান')}, ${country}`,
      }).addTo(map);
      marker.bindPopup(createPopupContent(), {
        // 320px: content 172 + margins = ~198 total, fits map + zoom column.
        maxWidth: Math.min(220, Math.max(150, window.innerWidth - 124)),
        minWidth: 140,
        autoPanPaddingTopLeft: [56, 16],
        autoPanPaddingBottomRight: [24, 56],
        keepInView: true,
      });
      const markerEl = marker.getElement();
      markerEl?.setAttribute('aria-label', Tx(`Map pin: ${city || 'Location'}, ${country}, ${ip}. Press Enter for details.`, `ম্যাপ পিন: ${city || 'অবস্থান'}, ${country}, ${ip}। বিস্তারিত দেখতে Enter চাপুন।`));

      markerRef.current = marker;
      mapInstanceRef.current = map;
    } else {
      // Map instance already exists, update position
      const map = mapInstanceRef.current;
      map.setView([lat, lng], 13, { animate: true });

      if (markerRef.current) {
        markerRef.current.setLatLng([lat, lng]);
        markerRef.current.setIcon(createPinIcon());
        markerRef.current.setPopupContent(createPopupContent());
        const popup = markerRef.current.getPopup();
        if (popup) {
          popup.options.maxWidth = Math.min(220, Math.max(150, window.innerWidth - 124));
          popup.options.autoPanPaddingTopLeft = [56, 16];
          popup.options.autoPanPaddingBottomRight = [24, 56];
          popup.update();
        }
        const markerEl = markerRef.current.getElement();
        markerEl?.setAttribute('aria-label', Tx(`Map pin: ${city || 'Location'}, ${country}, ${ip}. Press Enter for details.`, `ম্যাপ পিন: ${city || 'অবস্থান'}, ${country}, ${ip}। বিস্তারিত দেখতে Enter চাপুন।`));
        if (markerEl) markerEl.title = `${city || Tx('Location', 'অবস্থান')}, ${country} — ${ip}`;
      }
    }

    // Force multiple invalidateSize passes to guarantee crisp rendering inside dynamic flex containers
    const timers = [
      setTimeout(() => mapInstanceRef.current?.invalidateSize(), 60),
      setTimeout(() => mapInstanceRef.current?.invalidateSize(), 250),
      setTimeout(() => mapInstanceRef.current?.invalidateSize(), 600),
    ];

    // Setup ResizeObserver
    let resizeObserver: ResizeObserver | null = null;
    if (mapContainerRef.current && window.ResizeObserver) {
      resizeObserver = new ResizeObserver(() => {
        mapInstanceRef.current?.invalidateSize();
      });
      resizeObserver.observe(mapContainerRef.current);
    }

    return () => {
      timers.forEach(t => clearTimeout(t));
      if (resizeObserver) {
        resizeObserver.disconnect();
      }
    };
  }, [mapMode, lat, lng, hasValidCoords, createPinIcon, createPopupContent, city, country, ip, lang]);

  // Handle tile switch
  useEffect(() => {
    if (mapMode !== 'leaflet' || !mapInstanceRef.current) return;
    const map = mapInstanceRef.current;

    if (tileLayerRef.current) {
      map.removeLayer(tileLayerRef.current);
    }

    const config = TILE_LAYERS[activeTile];
    const newLayer = L.tileLayer(config.url, {
      attribution: config.attribution,
      maxZoom: config.maxZoom,
      subdomains: config.subdomains || 'abc',
    }).addTo(map);
    newLayer.on('tileerror', () => {
      if (!tileFallbackRef.current && activeTile === 'osm') {
        tileFallbackRef.current = true;
        setActiveTile('esri_street');
      }
    });

    tileLayerRef.current = newLayer;
  }, [activeTile, mapMode]);

  useEffect(() => {
    if (mapMode !== 'leaflet' && mapInstanceRef.current) {
      mapInstanceRef.current.remove();
      mapInstanceRef.current = null;
      tileLayerRef.current = null;
      markerRef.current = null;
    }
  }, [mapMode]);

  // Clean up on unmount
  useEffect(() => {
    return () => {
      if (mapInstanceRef.current) {
        mapInstanceRef.current.remove();
        mapInstanceRef.current = null;
      }
    };
  }, []);

  const handleCopyCoordinates = async () => {
    if (!hasValidCoords) return;
    try {
      await navigator.clipboard.writeText(`${lat.toFixed(6)}, ${lng.toFixed(6)}`);
      setCopiedCoords(true);
      setCopyFailed(false);
      setTimeout(() => setCopiedCoords(false), 2000);
    } catch {
      setCopiedCoords(false);
      setCopyFailed(true);
      setTimeout(() => setCopyFailed(false), 2500);
    }
  };

  const handleRecenter = () => {
    if (mapInstanceRef.current && hasValidCoords) {
      mapInstanceRef.current.setView([lat, lng], 13, { animate: true });
      markerRef.current?.openPopup();
    }
  };

  const handleZoomIn = () => mapInstanceRef.current?.zoomIn();
  const handleZoomOut = () => mapInstanceRef.current?.zoomOut();

  const toggleFullscreen = async () => {
    if (!mapWrapperRef.current) return;
    try {
      if (document.fullscreenElement === mapWrapperRef.current) await document.exitFullscreen();
      else await mapWrapperRef.current.requestFullscreen();
    } catch {
      return;
    }
  };

  useEffect(() => {
    if (!isLayerMenuOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setIsLayerMenuOpen(false); };
    const onClick = (e: MouseEvent) => {
      if (!(e.target as HTMLElement).closest('#map-layers-btn, #map-layers-menu')) setIsLayerMenuOpen(false);
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('click', onClick);
    return () => {
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('click', onClick);
    };
  }, [isLayerMenuOpen]);

  useEffect(() => {
    const onFullscreenChange = () => {
      setIsFullscreen(document.fullscreenElement === mapWrapperRef.current);
      setTimeout(() => mapInstanceRef.current?.invalidateSize(), 100);
    };
    document.addEventListener('fullscreenchange', onFullscreenChange);
    return () => document.removeEventListener('fullscreenchange', onFullscreenChange);
  }, []);

  const googleMapsUrl = `https://www.google.com/maps/search/?api=1&query=${lat},${lng}`;
  const osmUrl = `https://www.openstreetmap.org/?mlat=${lat}&mlon=${lng}#map=13/${lat}/${lng}`;
  const googleEmbedUrl = `https://maps.google.com/maps?q=${lat},${lng}&hl=en&z=13&output=embed`;

  return (
    <div 
      id="interactive-map-card"
      ref={mapWrapperRef}
      className={`relative rounded-2xl bg-white border border-slate-200/80 overflow-hidden shadow-sm flex flex-col transition-all hover:shadow-md ${isFullscreen ? 'fixed inset-0 z-50 rounded-none h-screen w-screen border-none' : ''}`}
    >
      {/* Header bar of the map */}
      <div className="relative z-30 p-3 sm:p-5 border-b border-slate-200/80 bg-slate-50/50 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0 flex-1 basis-56">
          <div className="p-2.5 rounded-xl bg-blue-600 text-white shadow-sm shadow-blue-500/20 shrink-0">
            <MapPin className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm sm:text-base font-bold text-slate-800 flex flex-wrap items-center gap-2 min-w-0">
              <span>{Tx('Geolocation & IP Map', 'জিওলোকেশন ও IP ম্যাপ')}</span>
              <span className="text-xs font-normal text-slate-600 px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 max-w-full break-words">
                {locationLabel}
              </span>
            </h3>
            <p className="text-xs text-slate-600 flex flex-wrap items-center gap-x-2 gap-y-0.5 mt-0.5 min-w-0">
              <span>{hasValidCoords ? Tx('Pinpointed coordinates via OpenStreetMap & Google Maps', 'OpenStreetMap ও Google Maps দিয়ে নির্দিষ্ট স্থানাঙ্ক') : Tx('Coordinates not reported — map unavailable for this result', 'স্থানাঙ্ক জানানো হয়নি — এই ফলের জন্য ম্যাপ পাওয়া যাচ্ছে না')}</span>
              {domain && (
                <span className="inline-flex items-center gap-1 font-mono text-blue-700 font-semibold break-all min-w-0">
                  &bull; {domain}
                </span>
              )}
            </p>
          </div>
        </div>

        {/* Controls & external map links */}
        <div className="relative flex items-center gap-2 flex-wrap min-w-0">
          {hasValidCoords && <div className="flex items-center p-1 bg-slate-200/70 rounded-xl text-xs font-semibold text-slate-600">
            <button onClick={() => setMapMode('leaflet')} className={`px-2.5 min-h-10 rounded-lg transition-all cursor-pointer flex items-center gap-1 ${mapMode === 'leaflet' ? 'bg-white text-blue-700 shadow-xs font-bold' : 'hover:text-slate-900'}`}>
              <MapIcon className="h-3.5 w-3.5" /><span>{Tx('Interactive Map', 'ইন্টারঅ্যাক্টিভ ম্যাপ')}</span>
            </button>
            <button onClick={() => setMapMode('google')} className={`px-2.5 min-h-10 rounded-lg transition-all cursor-pointer flex items-center gap-1 ${mapMode === 'google' ? 'bg-white text-blue-700 shadow-xs font-bold' : 'hover:text-slate-900'}`}>
              <Globe2 className="h-3.5 w-3.5" /><span>{Tx('Google Maps View', 'Google Maps ভিউ')}</span>
            </button>
          </div>}
          {/* Layer switcher menu */}
          {hasValidCoords && mapMode === 'leaflet' && <div>
            <button
              id="map-layers-btn"
              onClick={() => setIsLayerMenuOpen(!isLayerMenuOpen)}
              className="flex items-center gap-1.5 px-2.5 min-h-10 rounded-lg bg-white hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-200 shadow-xs transition-colors cursor-pointer"
              title={Tx('Change map style', 'ম্যাপের ধরন বদলান')} aria-haspopup="menu" aria-expanded={isLayerMenuOpen}
            >
              <Layers className="h-3.5 w-3.5 text-blue-600" />
              <span className="hidden sm:inline">{TILE_LAYERS[activeTile].name}</span>
            </button>

            {isLayerMenuOpen && (
              <div id="map-layers-menu" role="menu" className="absolute right-0 top-[calc(100%+6px)] w-[min(15rem,calc(100vw-2rem))] max-w-[calc(100vw-2rem)] max-h-[70dvh] overflow-y-auto rounded-xl bg-white border border-slate-200 shadow-xl z-40 py-1.5 text-xs">
                <div className="px-3 py-1.5 font-bold text-slate-600 uppercase tracking-wider text-[10px] border-b border-slate-100">{Tx('Open Source & Satellite Maps', 'ওপেন সোর্স ও স্যাটেলাইট ম্যাপ')}</div>
                {(Object.keys(TILE_LAYERS) as TileSource[]).map((key) => (
                  <button
                    key={key}
                    onClick={() => {
                      setActiveTile(key);
                      setIsLayerMenuOpen(false);
                    }}
                    className={`w-full text-left px-3 py-2.5 min-h-10 flex items-center justify-between transition-colors cursor-pointer ${
                      activeTile === key ? 'bg-blue-50 text-blue-700 font-semibold' : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex flex-col"><span className="font-medium text-slate-900">{TILE_LAYERS[key].name}</span><span className="text-[10px] text-slate-500">{TILE_LAYERS[key].tag}</span></div>
                    {activeTile === key && <Check className="h-4 w-4 text-blue-600 shrink-0" />}
                  </button>
                ))}
              </div>
            )}
          </div>}

          {/* Coordinates chip */}
          {hasValidCoords && mapMode === 'leaflet' && (
            <button
              id="copy-coords-btn"
              onClick={handleCopyCoordinates}
              className="flex items-center gap-1.5 px-2.5 min-h-10 rounded-lg bg-white hover:bg-slate-100 text-xs font-mono text-slate-700 border border-slate-200 shadow-xs transition-colors cursor-pointer"
              title={Tx('Copy GPS coordinates', 'GPS স্থানাঙ্ক কপি করুন')}
            >
              {copiedCoords ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5 text-slate-400" />}
              <span>{copyFailed ? Tx('Copy failed', 'কপি ব্যর্থ') : `${lat.toFixed(4)}, ${lng.toFixed(4)}`}</span>
            </button>
          )}

          {hasValidCoords && <button onClick={toggleFullscreen} className="h-10 w-10 grid place-items-center rounded-lg bg-white hover:bg-slate-100 text-slate-600 hover:text-slate-900 border border-slate-200 shadow-xs transition-colors cursor-pointer" title={isFullscreen ? Tx('Exit Fullscreen', 'ফুলস্ক্রিন থেকে বের হন') : Tx('Fullscreen Map', 'ফুলস্ক্রিন ম্যাপ')} aria-label={isFullscreen ? Tx('Exit Fullscreen', 'ফুলস্ক্রিন থেকে বের হন') : Tx('Fullscreen Map', 'ফুলস্ক্রিন ম্যাপ')}>
            {isFullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </button>}

          {/* Recenter button (Leaflet only; Google iframe cannot be recentred) */}
          {hasValidCoords && mapMode === 'leaflet' && (
            <button
              id="recenter-map-btn"
              onClick={handleRecenter}
              className="h-10 w-10 grid place-items-center rounded-lg bg-white hover:bg-slate-100 text-slate-600 hover:text-slate-900 border border-slate-200 shadow-xs transition-colors cursor-pointer"
              title={Tx('Recenter pin on map', 'ম্যাপে পিন আবার কেন্দ্রে আনুন')} aria-label={Tx('Recenter pin on map', 'ম্যাপে পিন আবার কেন্দ্রে আনুন')}
            >
              <Crosshair className="h-4 w-4" />
            </button>
          )}

          {/* Open in Google Maps */}
          {hasValidCoords && (
            <a
              id="google-maps-link"
              href={googleMapsUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="print-link hidden sm:inline-flex min-h-10 items-center gap-1 px-2.5 rounded-lg bg-white hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-200 shadow-xs transition-colors"
            >
              <span>Google Maps</span>
              <ExternalLink className="h-3 w-3 text-slate-400" />
            </a>
          )}

          {/* Open in OpenStreetMap */}
          {hasValidCoords && (
            <a
              id="osm-link"
              href={osmUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="print-link hidden md:inline-flex min-h-10 items-center gap-1 px-2.5 rounded-lg bg-white hover:bg-slate-100 text-xs font-medium text-slate-700 border border-slate-200 shadow-xs transition-colors"
            >
              <span>OSM</span>
              <ExternalLink className="h-3 w-3 text-slate-400" />
            </a>
          )}
        </div>
      </div>

      {/* Map viewport */}
      <div className={`relative w-full ${isFullscreen ? 'flex-1 h-full' : 'h-80 sm:h-96 min-h-[340px]'} bg-slate-100`}>
        {hasValidCoords ? (
          <>
            {mapMode === 'leaflet' ? <div ref={mapContainerRef} className="absolute inset-0 z-0 h-full w-full" /> : <iframe title={Tx('Google Maps Location View', 'Google Maps অবস্থান ভিউ')} src={googleEmbedUrl} className="absolute inset-0 z-0 h-full w-full border-0" loading="lazy" allowFullScreen />}

            {mapMode === 'leaflet' && <div className="absolute top-3 left-3 z-10 flex flex-col gap-1.5 bg-white/90 backdrop-blur-md p-1 rounded-xl border border-slate-200/90 shadow-md">
              <button onClick={handleZoomIn} className="grid h-10 w-10 place-items-center rounded-lg hover:bg-slate-100 text-slate-700 transition-colors cursor-pointer" title={Tx('Zoom in', 'জুম ইন')} aria-label={Tx('Zoom in', 'জুম ইন')}><ZoomIn className="h-4 w-4" /></button>
              <button onClick={handleZoomOut} className="grid h-10 w-10 place-items-center rounded-lg hover:bg-slate-100 text-slate-700 transition-colors cursor-pointer" title={Tx('Zoom out', 'জুম আউট')} aria-label={Tx('Zoom out', 'জুম আউট')}><ZoomOut className="h-4 w-4" /></button>
              <div className="h-px bg-slate-200 my-0.5" />
              <button onClick={handleRecenter} className="grid h-10 w-10 place-items-center rounded-lg hover:bg-slate-100 text-blue-700 transition-colors cursor-pointer" title={Tx('Recenter pin', 'পিন আবার কেন্দ্রে আনুন')} aria-label={Tx('Recenter pin', 'পিন আবার কেন্দ্রে আনুন')}><Crosshair className="h-4 w-4" /></button>
            </div>}
            
            {/* Subtle Map Overlay Badge */}
            <div className="map-overlay-wrap absolute bottom-3 left-3 z-10 pointer-events-none">
              <div className="map-overlay-badge px-3 py-1.5 rounded-xl bg-white/95 backdrop-blur-md border border-slate-200 text-xs font-mono text-slate-700 flex flex-wrap items-center gap-x-2 gap-y-0.5 shadow-md">
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500 animate-pulse"></span>
                <span className="font-semibold text-slate-900 break-words min-w-0">{city || Tx('Location', 'অবস্থান')}</span>
                <span className="text-slate-500" aria-hidden="true">&bull;</span>
                <span className="break-words min-w-0">{country}</span>
                <span className="text-slate-500" aria-hidden="true">&bull;</span>
                <span className="text-blue-700 font-bold whitespace-nowrap">{ip}</span>
              </div>
            </div>
          </>
        ) : (
          <div className="absolute inset-0 flex flex-col items-center justify-center p-6 text-center">
            <div className="p-4 rounded-full bg-blue-50 text-blue-600 mb-3">
              <Globe2 className="h-8 w-8" />
            </div>
            <h4 className="text-sm font-semibold text-slate-700">{Tx('Coordinates Not Resolved', 'স্থানাঙ্ক পাওয়া যায়নি')}</h4>
            <p className="map-placeholder-note text-xs text-slate-600 max-w-xs mt-1">
              {Tx('Geographic coordinates could not be pinpointed for this IP or domain range.', 'এই IP বা ডোমেইন রেঞ্জের ভৌগোলিক স্থানাঙ্ক নির্দিষ্ট করা যায়নি।')}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
