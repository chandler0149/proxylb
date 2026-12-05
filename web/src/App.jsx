import React, { useState, useEffect, useRef } from 'react';
import { LineChart, Line, ResponsiveContainer, YAxis, Tooltip } from 'recharts';
import './App.css';

function App() {
  const [apiHost, setApiHost] = useState(() => {
    return localStorage.getItem('raptorlb_api_host') || window.location.origin;
  });
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('all'); // 'all', 'groups', 'backends', 'filter'
  const [backendSearch, setBackendSearch] = useState('');
  const [expandedItems, setExpandedItems] = useState(new Set());

  const [filterRules, setFilterRules] = useState([]);
  const [filterUrls, setFilterUrls] = useState([]);
  const [newRule, setNewRule] = useState('');
  const [newUrl, setNewUrl] = useState('');
  const [newUrlTag, setNewUrlTag] = useState('');
  const [isAddingRule, setIsAddingRule] = useState(false);
  const [isAddingUrl, setIsAddingUrl] = useState(false);
  const [checkTarget, setCheckTarget] = useState('');
  const [checkResult, setCheckResult] = useState(null); // { blocked: bool } or null or 'loading'

  const previousInboundsRef = useRef({});
  const previousBackendsRef = useRef({});
  const lastFetchTimeRef = useRef(Date.now());
  const [inboundSpeeds, setInboundSpeeds] = useState({});
  const [backendSpeeds, setBackendSpeeds] = useState({});

  // CPU & Memory history for line charts
  const previousCpuRef = useRef(null);
  const [cpuHistory, setCpuHistory] = useState(() => Array(30).fill({ time: '', cpu: 0 }));
  const [memHistory, setMemHistory] = useState(() => Array(30).fill({ time: '', rss: 0 }));

  // Sync API host to localStorage
  const handleApiHostChange = (e) => {
    const val = e.target.value;
    setApiHost(val);
    localStorage.setItem('raptorlb_api_host', val);
  };

  // Utility: push a new entry into a fixed-length rolling history array.
  const pushHistory = (arr, entry) => {
    const next = [...arr];
    next.shift();
    next.push(entry);
    return next;
  };

  const toggleExpand = (id) => {
    setExpandedItems(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  // Fetch status helper
  const fetchStatus = async () => {
    try {
      const host = apiHost.replace(/\/$/, ''); // strip trailing slash
      const response = await fetch(`${host}/api/status`);
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }
      const json = await response.json();
      
      const now = Date.now();
      const timeDiffSec = (now - lastFetchTimeRef.current) / 1000;
      const timeLabel = new Date(now).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' });
      
      if (json.inbounds && timeDiffSec > 0) {
        setInboundSpeeds(prevSpeeds => {
          const nextSpeeds = { ...prevSpeeds };
          json.inbounds.forEach(inbound => {
            const uniqueId = `inbound-${inbound.name}-${inbound.listen}`;
            const prev = previousInboundsRef.current[uniqueId];
            let txSpeed = 0;
            let rxSpeed = 0;
            if (prev) {
              const txDiff = Math.max(0, inbound.tx_bytes - prev.tx_bytes);
              const rxDiff = Math.max(0, inbound.rx_bytes - prev.rx_bytes);
              txSpeed = Number((txDiff / timeDiffSec).toFixed(2));
              rxSpeed = Number((rxDiff / timeDiffSec).toFixed(2));
            }
            
            if (!nextSpeeds[uniqueId]) {
              nextSpeeds[uniqueId] = Array(10).fill({ time: '', tx_speed: 0, rx_speed: 0 });
            }
            nextSpeeds[uniqueId] = pushHistory(
              nextSpeeds[uniqueId],
              { time: timeLabel, tx_speed: txSpeed, rx_speed: rxSpeed }
            );
            
            previousInboundsRef.current[uniqueId] = {
              tx_bytes: inbound.tx_bytes,
              rx_bytes: inbound.rx_bytes
            };
          });
          return nextSpeeds;
        });
      }

      if (json.backends && timeDiffSec > 0) {
        setBackendSpeeds(prevSpeeds => {
          const nextSpeeds = { ...prevSpeeds };
          json.backends.forEach(b => {
            const prev = previousBackendsRef.current[b.name];
            let txSpeed = 0;
            let rxSpeed = 0;
            if (prev) {
              const txDiff = Math.max(0, b.bytes_up - prev.bytes_up);
              const rxDiff = Math.max(0, b.bytes_down - prev.bytes_down);
              txSpeed = Number((txDiff / timeDiffSec).toFixed(2));
              rxSpeed = Number((rxDiff / timeDiffSec).toFixed(2));
            }
            
            if (!nextSpeeds[b.name]) {
              nextSpeeds[b.name] = Array(10).fill({ time: '', tx_speed: 0, rx_speed: 0 });
            }
            nextSpeeds[b.name] = pushHistory(
              nextSpeeds[b.name],
              { time: timeLabel, tx_speed: txSpeed, rx_speed: rxSpeed }
            );
            
            previousBackendsRef.current[b.name] = {
              bytes_up: b.bytes_up,
              bytes_down: b.bytes_down
            };
          });
          return nextSpeeds;
        });
      }
      // CPU usage computation from cumulative times
      if (json.cpu && timeDiffSec > 0) {
        const cur = json.cpu;
        const curTotal = cur.user_time_us + cur.system_time_us;
        const prev = previousCpuRef.current;
        let cpuPercent = 0;
        if (prev !== null) {
          const deltaCpu = curTotal - prev.total;
          const deltaWallUs = timeDiffSec * 1_000_000;
          cpuPercent = Math.min(100, Math.max(0, (deltaCpu / (deltaWallUs * cur.num_cpus)) * 100));
        }
        previousCpuRef.current = { total: curTotal };
        setCpuHistory(h => pushHistory(h, { time: timeLabel, cpu: Number(cpuPercent.toFixed(1)) }));
      }

      // Memory history
      if (json.memory) {
        setMemHistory(h => pushHistory(h, { time: timeLabel, rss: json.memory.rss }));
      }

      lastFetchTimeRef.current = now;
      
      setData(json);
      setError(null);
    } catch (err) {
      console.error('Fetch failed:', err);
      setError(`Failed to connect to RaptorLB API at ${apiHost}. Make sure the server is running and CORS is enabled.`);
    } finally {
      setLoading(false);
    }
  };

  // Poll API every 1 second
  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 1000);
    return () => clearInterval(interval);
  }, [apiHost]);

  // Toggle backend enabled state
  const handleToggleBackend = async (name, currentEnabled) => {
    try {
      const host = apiHost.replace(/\/$/, '');
      const action = currentEnabled ? 'disable' : 'enable';
      const response = await fetch(`${host}/api/backends/${name}/${action}`, {
        method: 'POST',
      });
      if (!response.ok) {
        throw new Error(`Failed to ${action} backend ${name}`);
      }
      // Re-fetch status immediately
      fetchStatus();
    } catch (err) {
    }
  };

  // Toggle group enabled state
  const handleToggleGroup = async (name, currentEnabled) => {
    try {
      const host = apiHost.replace(/\/$/, '');
      const action = currentEnabled ? 'disable' : 'enable';
      const response = await fetch(`${host}/api/groups/${name}/${action}`, {
        method: 'POST',
      });
      if (!response.ok) {
        throw new Error(`Failed to ${action} group ${name}`);
      }
      // Re-fetch status immediately
      fetchStatus();
    } catch (err) {
    }
  };

  const fetchFilterData = async () => {
    try {
      const host = apiHost.replace(/\/$/, '');
      const res = await fetch(`${host}/api/filter/items`);
      if (res.ok) {
        const data = await res.json();
        setFilterRules(data.rules || []);
        setFilterUrls(data.urls || []);
      }
    } catch (err) {
      console.error('Failed to fetch filter data', err);
    }
  };

  useEffect(() => {
    if (activeTab === 'filter') {
      fetchFilterData();
    }
  }, [activeTab]);

  const handleAddRule = async () => {
    if (!newRule.trim()) return;
    const rulesArray = newRule.split('\n').map(r => r.trim()).filter(r => r);
    if (rulesArray.length === 0) return;

    setIsAddingRule(true);
    try {
      const host = apiHost.replace(/\/$/, '');
      await fetch(`${host}/api/filter/items`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'rule', rules: rulesArray })
      });
      setNewRule('');
      fetchFilterData();
      fetchStatus();
    } catch (err) { alert(err.message); }
    finally { setIsAddingRule(false); }
  };

  const handleDeleteRule = async (rule) => {
    try {
      const host = apiHost.replace(/\/$/, '');
      await fetch(`${host}/api/filter/items`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'rule', rules: [rule] })
      });
      fetchFilterData();
      fetchStatus();
    } catch (err) { alert(err.message); }
  };

  const handleAddUrl = async () => {
    if (!newUrl.trim()) return;
    setIsAddingUrl(true);
    try {
      const host = apiHost.replace(/\/$/, '');
      const res = await fetch(`${host}/api/filter/items`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'url', url: newUrl.trim(), tag: newUrlTag.trim() })
      });
      if (!res.ok) throw new Error('Failed to add list (maybe invalid or unreachable)');
      setNewUrl('');
      setNewUrlTag('');
      fetchFilterData();
      fetchStatus();
    } catch (err) { alert(err.message); }
    finally { setIsAddingUrl(false); }
  };

  const handleDeleteUrl = async (urlObj) => {
    try {
      const host = apiHost.replace(/\/$/, '');
      await fetch(`${host}/api/filter/items`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'url', url: urlObj.url })
      });
      fetchFilterData();
      fetchStatus();
    } catch (err) { alert(err.message); }
  };

  const handleToggleFilter = async () => {
    if (!data?.adblock) return;
    try {
      const host = apiHost.replace(/\/$/, '');
      await fetch(`${host}/api/filter/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: !data.adblock.enabled,
          block_private_addresses: false
        })
      });
      fetchStatus();
    } catch (err) { alert(err.message); }
  };

  const handleCheckTarget = async () => {
    if (!checkTarget.trim()) return;
    setCheckResult('loading');
    try {
      const host = apiHost.replace(/\/$/, '');
      const res = await fetch(`${host}/api/filter/check?target=${encodeURIComponent(checkTarget.trim())}`);
      if (!res.ok) throw new Error('Check failed');
      const data = await res.json();
      setCheckResult({ blocked: data.blocked });
    } catch (err) {
      alert(err.message);
      setCheckResult(null);
    }
  };

  // Utility to format bytes
  const formatBytes = (n) => {
    if (!n || n <= 0) return '0.00 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.max(0, Math.min(Math.floor(Math.log2(n) / 10), units.length - 1));
    const val = n / Math.pow(1024, i);
    return val.toFixed(2) + ' ' + units[i];
  };

  // Utility to format time
  const formatTime = (ts) => {
    if (!ts) return '—';
    const d = new Date(ts);
    return d.toLocaleTimeString();
  };

  // If loading and no data yet
  if (loading && !data) {
    return (
      <div className="container" style={{ justifyContent: 'center', alignItems: 'center', height: '80vh' }}>
        <div className="refresh-badge">
          <span className="refresh-dot"></span>
          Loading RaptorLB dashboard...
        </div>
      </div>
    );
  }

  // Calculate overall stats from backends
  const backends = data?.backends || [];
  const totalBytesUp = backends.reduce((acc, b) => acc + (b.bytes_up || 0), 0);
  const totalBytesDown = backends.reduce((acc, b) => acc + (b.bytes_down || 0), 0);
  const totalActiveConns = backends.reduce((acc, b) => acc + Math.max(0, b.active_connections || 0), 0);
  const totalConns = backends.reduce((acc, b) => acc + (b.total_connections || 0), 0);
  const totalPoolHits = backends.reduce((acc, b) => acc + (b.pool_hits || 0), 0);
  const totalPoolMisses = backends.reduce((acc, b) => acc + (b.pool_misses || 0), 0);
  const totalPoolStale = backends.reduce((acc, b) => acc + (b.pool_stale || 0), 0);
  const healthyCount = backends.filter((b) => b.healthy).length;

  const totalPoolRequests = totalPoolHits + totalPoolMisses + totalPoolStale;
  const globalHitRate = totalPoolRequests > 0 ? ((totalPoolHits / totalPoolRequests) * 100) : 0;

  let healthStatusClass = 'beacon-red';
  let healthText = 'All Unhealthy';
  if (healthyCount === backends.length && backends.length > 0) {
    healthStatusClass = 'beacon-green';
    healthText = 'All Backends Healthy';
  } else if (healthyCount > 0) {
    healthStatusClass = 'beacon-yellow';
    healthText = `${healthyCount} / ${backends.length} Healthy`;
  }

  // 1. Sort inbound stats by data usage (tx_bytes + rx_bytes) descending
  const sortedInbounds = [...(data?.inbounds || [])].sort((a, b) => {
    const usageA = (a.tx_bytes || 0) + (a.rx_bytes || 0);
    const usageB = (b.tx_bytes || 0) + (b.rx_bytes || 0);
    return usageB - usageA;
  });

  // Render a backend card helper
  const renderBackendCard = (b) => {
    const totalRequests = b.pool_hits + b.pool_misses + b.pool_stale;
    const hitRate = totalRequests > 0 ? ((b.pool_hits / totalRequests) * 100).toFixed(1) + '% hit rate' : 'no requests yet';

    // 2. Health check result should limit to 5 history items
    // Since newer results are appended at the end of the history array in backend,
    // reversing gives newest first, and then we slice to 5 items.
    const recentHistory = [...(b.history || [])].reverse().slice(0, 5);

    const isExpanded = expandedItems.has(b.name);

    return (
      <div key={b.name} className={`card ${isExpanded ? 'expanded' : 'collapsed'}`}>
        <div className="card-header" onClick={() => toggleExpand(b.name)} style={{ cursor: 'pointer', paddingBottom: isExpanded ? '1rem' : '0' }}>
          <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, flex: 1 }}>
            <div className="card-name" style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span data-tooltip={b.name} style={{ display: 'inline-flex', flex: '0 1 auto', minWidth: 0 }}>
                <span className="truncate-text" title={b.name} style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{b.name}</span>
              </span>
              {b.group && <span className="card-group-tag" style={{ flexShrink: 0 }}>{b.group}</span>}
              <div onClick={(e) => e.stopPropagation()} style={{ flexShrink: 0 }}>
                <label className="toggle-switch">
                  <input
                    type="checkbox"
                    checked={b.enabled}
                    onChange={() => handleToggleBackend(b.name, b.enabled)}
                  />
                  <span className="slider"></span>
                </label>
              </div>
            </div>
            <div data-tooltip={b.address} style={{ display: 'flex', minWidth: 0 }}>
              <div className="card-address" title={b.address} style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', width: '100%' }}>{b.address}</div>
            </div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', flexShrink: 0 }}>
            <span className={`status-badge ${!b.enabled ? 'status-disabled' : (b.healthy ? 'status-healthy' : 'status-unhealthy')}`}>
              <span className="status-dot"></span>
              {!b.enabled ? 'Disabled' : (b.healthy ? 'Healthy' : 'Unhealthy')}
            </span>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              {Math.max(0, b.active_connections)} conn
            </span>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              {b.last_latency_ms != null ? `${b.last_latency_ms} ms` : '—'}
            </span>
          </div>
        </div>

        {isExpanded && (
          <div className="card-body">

        <div className="metrics">
          <div className="metric">
            <span className="metric-label">Latency</span>
            <span className="metric-value">
              {b.last_latency_ms != null ? `${b.last_latency_ms} ms` : '—'}
              {b.handshake_latency_ms != null ? ` (HS: ${b.handshake_latency_ms} ms)` : ''}
            </span>
          </div>
          <div className="metric">
            <span className="metric-label">Failures</span>
            <span className="metric-value" style={{ color: b.consecutive_failures > 0 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
              {b.consecutive_failures}
            </span>
            <button
              className={`tab-btn ${activeTab === 'clients' ? 'active' : ''}`}
              onClick={() => setActiveTab('clients')}
            >
              Client IPs
            </button>
          </div>
        </div>

        <div className="traffic-row">
          <div className="traffic-item">
            <span className="traffic-label">Upload</span>
            <span className="traffic-value upload" style={{ display: 'flex', flexDirection: 'column' }}>
              {formatBytes(b.bytes_up)}
              <span style={{ fontSize: '0.75rem', opacity: 0.8 }}>↑ {formatBytes(backendSpeeds[b.name]?.[9]?.tx_speed || 0)}/s</span>
            </span>
          </div>
          <div className="traffic-item">
            <span className="traffic-label">Download</span>
            <span className="traffic-value download" style={{ display: 'flex', flexDirection: 'column' }}>
              {formatBytes(b.bytes_down)}
              <span style={{ fontSize: '0.75rem', opacity: 0.8 }}>↓ {formatBytes(backendSpeeds[b.name]?.[9]?.rx_speed || 0)}/s</span>
            </span>
          </div>
          <div className="traffic-item">
            <span className="traffic-label">Active</span>
            <span className="traffic-value active">{Math.max(0, b.active_connections)}</span>
          </div>
          <div className="traffic-item">
            <span className="traffic-label">Total Conn</span>
            <span className="traffic-value">{b.total_connections}</span>
          </div>
        </div>

        <div style={{ height: '60px', marginTop: '10px' }}>
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={backendSpeeds[b.name] || Array(10).fill({ tx_speed: 0, rx_speed: 0 })}>
              <Line type="monotone" dataKey="tx_speed" stroke="#ffa726" strokeWidth={2} dot={false} isAnimationActive={false} />
              <Line type="monotone" dataKey="rx_speed" stroke="var(--accent-green)" strokeWidth={2} dot={false} isAnimationActive={false} />
              <YAxis hide domain={['auto', 'auto']} />
              <Tooltip
                contentStyle={{ backgroundColor: 'rgba(0,0,0,0.8)', border: 'none', borderRadius: '4px', fontSize: '0.75rem', color: '#fff' }}
                formatter={(value) => `${formatBytes(value)}/s`}
                labelFormatter={() => ''}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="pool-row">
          <div className="pool-item">
            <span className="pool-label">Pool Hits</span>
            <span className="pool-value hit">{b.pool_hits}</span>
            <span className="pool-hit-rate">{hitRate}</span>
          </div>
          <div className="pool-item">
            <span className="pool-label">Pool Misses</span>
            <span className="pool-value miss">{b.pool_misses}</span>
            <span className="pool-hit-rate">pool empty → fresh</span>
          </div>
          <div className="pool-item">
            <span className="pool-label">Stale Evicted</span>
            <span className="pool-value stale">{b.pool_stale}</span>
            <span className="pool-hit-rate">dead → replaced</span>
          </div>
        </div>

        <div>
          <div className="history-title" style={{ marginBottom: '0.5rem' }}>Recent Health Checks (Max 5)</div>
          {recentHistory.length === 0 ? (
            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', fontStyle: 'italic' }}>No checks run yet</div>
          ) : (
            <table className="history-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Status</th>
                  <th>Latency (HS)</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {recentHistory.map((h, idx) => (
                  <tr key={idx}>
                    <td>{formatTime(h.timestamp)}</td>
                    <td className={h.success ? 'history-success' : 'history-fail'}>
                      {h.success ? '✓ OK' : '✗ FAIL'}
                    </td>
                    <td>
                      {h.latency_ms != null ? `${h.latency_ms} ms` : '—'}
                      {h.handshake_latency_ms != null ? ` (${h.handshake_latency_ms} ms)` : ''}
                    </td>
                    <td>
                      <div data-tooltip={h.error || ''} style={{ display: 'inline-flex', maxWidth: '160px' }}>
                        <div className="error-text" title={h.error || ''} style={{ maxWidth: '100%' }}>
                          {h.error || 'OK'}
                        </div>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          </div>
          </div>
        )}
      </div>
    );
  };

  // Calculate total data usage recursively for a node
  const getUsage = (node) => {
    if (node.type === 'backend') {
       return (node.status.bytes_up || 0) + (node.status.bytes_down || 0);
    } else if (node.type === 'group') {
       return (node.members || []).reduce((acc, m) => acc + getUsage(m), 0);
    }
    return 0;
  };

  // Helper to render tree/routing nodes
  const renderTreeItem = (item, index) => {
    if (item.type === 'backend') {
      return (
        <div key={`tree-${item.status.name}-${index}`} className="tree-node-wrapper">
          {renderBackendCard(item.status)}
        </div>
      );
    } else if (item.type === 'group') {
      // Sort members by data usage descending
      const sortedMembers = [...(item.members || [])].sort((a, b) => getUsage(b) - getUsage(a));

      const groupId = `group-${item.name}`;
      const isExpanded = expandedItems.has(groupId);

      return (
        <div key={`tree-${item.name}-${index}`} className="tree-node-wrapper">
          <div className={`tree-group-card ${!item.enabled ? 'group-disabled' : ''} ${isExpanded ? 'expanded' : 'collapsed'}`}>
            <div className="card-header" onClick={() => toggleExpand(groupId)} style={{ alignItems: 'center', cursor: 'pointer', display: 'flex', gap: '8px' }}>
              <div className="card-name" style={{ fontSize: '1.15rem', display: 'flex', flex: '1', minWidth: 0 }}>
                <span data-tooltip={`Group: ${item.name}`} style={{ display: 'inline-flex', flex: '0 1 auto', minWidth: 0 }}>
                  <span className="truncate-text" title={`Group: ${item.name}`} style={{ display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {isExpanded ? '📂' : '📁'} Group: {item.name}
                  </span>
                </span>
              </div>
              <span className="card-group-tag" style={{ background: 'rgba(0, 176, 255, 0.1)', color: 'var(--accent-blue)', border: '1px solid rgba(0, 176, 255, 0.2)', padding: '3px 10px', borderRadius: '12px', fontSize: '0.8rem', textTransform: 'uppercase', fontWeight: 600, flexShrink: 0 }}>
                {item.strategy}
              </span>
              <div onClick={(e) => e.stopPropagation()} style={{ flexShrink: 0 }}>
                <label className="toggle-switch">
                  <input
                    type="checkbox"
                    checked={item.enabled}
                    onChange={() => handleToggleGroup(item.name, item.enabled)}
                  />
                  <span className="slider"></span>
                </label>
              </div>
            </div>
          </div>
          {isExpanded && (
            <div className="tree-group-children">
              {sortedMembers.map((m, i) => renderTreeItem(m, i))}
            </div>
          )}
        </div>
      );
    }
    return null;
  };

  return (
    <div className="container">
      {/* Header controls & config */}
      <div className="header">
        <div className="header-title-area">
          <h1>🦖 RaptorLB Status</h1>
          <div className="subtitle">High-Performance SOCKS5 Proxy Load Balancer & Failover Management</div>
        </div>
        <div className="header-controls">
          <div className="api-config">
            <label htmlFor="apiHostInput">API:</label>
            <input
              id="apiHostInput"
              type="text"
              value={apiHost}
              onChange={handleApiHostChange}
              placeholder="e.g. http://localhost:9090"
            />
          </div>
          <div className="refresh-badge">
            <span className="refresh-dot"></span>
            Auto-refresh (5s)
          </div>
        </div>
      </div>

      {/* Error alert */}
      {error && (
        <div style={{ background: 'rgba(255, 61, 113, 0.1)', border: '1px solid var(--accent-red)', padding: '1rem', borderRadius: '12px', color: 'var(--accent-red)', fontSize: '0.9rem' }}>
          ⚠️ {error}
        </div>
      )}

      {/* 1. Overall Stats Panel */}
      <div className="summary-grid">
        {/* Health */}
        <div className="summary-card health">
          <div className="summary-card-header">
            <span className="summary-card-title">System Status</span>
            <div className="beacon-container">
              <span className="summary-card-subtext">{healthText}</span>
              <div className={`beacon ${healthStatusClass}`}>
                <span className="beacon-pulse"></span>
              </div>
            </div>
          </div>
          <div className="summary-card-value">
            {healthyCount} / {backends.length}
          </div>
          <div className="summary-card-subtext">Active load balancer nodes</div>
        </div>

        {/* Traffic */}
        <div className="summary-card">
          <div className="summary-card-header">
            <span className="summary-card-title">Total Bandwidth</span>
            <span className="summary-card-icon">⚡</span>
          </div>
          <div className="summary-card-value" style={{ fontSize: '1.6rem', marginBottom: '0.7rem' }}>
            {formatBytes(totalBytesUp + totalBytesDown)}
          </div>
          <div className="summary-card-subtext" style={{ gap: '12px' }}>
            <span style={{ color: '#ffa726' }}>▲ {formatBytes(totalBytesUp)}</span>
            <span style={{ color: 'var(--accent-green)' }}>▼ {formatBytes(totalBytesDown)}</span>
          </div>
        </div>

        {/* Connections */}
        <div className="summary-card">
          <div className="summary-card-header">
            <span className="summary-card-title">Active Connections</span>
            <span className="summary-card-icon">🔌</span>
          </div>
          <div className="summary-card-value">{totalActiveConns}</div>
          <div className="summary-card-subtext">Historical total: {totalConns}</div>
        </div>

        {/* Pool performance */}
        <div className="summary-card">
          <div className="summary-card-header">
            <span className="summary-card-title">Global Pool Hit Rate</span>
            <span className="summary-card-icon">💾</span>
          </div>
          <div className="summary-card-value">{globalHitRate.toFixed(1)}%</div>
          <div className="summary-card-subtext">
            Hits: {totalPoolHits} / Misses: {totalPoolMisses}
          </div>
        </div>

        {/* CPU Usage */}
        <div className="summary-card">
          <div className="summary-card-header">
            <span className="summary-card-title">CPU Usage</span>
            <span className="summary-card-icon">⚙️</span>
          </div>
          <div className="summary-card-value">
            {cpuHistory[cpuHistory.length - 1]?.cpu?.toFixed(1) || '0.0'}%
          </div>
          <div style={{ height: '50px', marginTop: '4px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={cpuHistory}>
                <Line type="monotone" dataKey="cpu" stroke="#ff7043" strokeWidth={2} dot={false} isAnimationActive={false} />
                <YAxis hide domain={[0, 'auto']} />
                <Tooltip
                  contentStyle={{ backgroundColor: 'rgba(0,0,0,0.8)', border: 'none', borderRadius: '4px', fontSize: '0.75rem', color: '#fff' }}
                  formatter={(value) => `${value}%`}
                  labelFormatter={() => ''}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="summary-card-subtext">
            {data?.cpu?.num_cpus || '?'} logical CPUs
          </div>
        </div>

        {/* Memory Footprint */}
        <div className="summary-card">
          <div className="summary-card-header">
            <span className="summary-card-title">Memory (RSS)</span>
            <span className="summary-card-icon">🧠</span>
          </div>
          <div className="summary-card-value">
            {data?.memory?.rss ? formatBytes(data.memory.rss) : 'N/A'}
          </div>
          <div style={{ height: '50px', marginTop: '4px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={memHistory}>
                <Line type="monotone" dataKey="rss" stroke="#ab47bc" strokeWidth={2} dot={false} isAnimationActive={false} />
                <YAxis hide domain={['auto', 'auto']} />
                <Tooltip
                  contentStyle={{ backgroundColor: 'rgba(0,0,0,0.8)', border: 'none', borderRadius: '4px', fontSize: '0.75rem', color: '#fff' }}
                  formatter={(value) => formatBytes(value)}
                  labelFormatter={() => ''}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="summary-card-subtext">
            VM: {data?.memory?.vmsize ? formatBytes(data.memory.vmsize) : 'N/A'}
          </div>
        </div>

        {/* AdBlock Guard */}
        <div className={`summary-card ${data?.adblock?.enabled ? 'adblock-enabled' : 'adblock-disabled'}`}>
          <div className="summary-card-header">
            <span className="summary-card-title">Filter Engine</span>
            <div className="beacon-container">
              <span className="summary-card-subtext">
                {data?.adblock?.enabled ? 'Active' : 'Disabled'}
              </span>
              <div className={`beacon ${data?.adblock?.enabled ? 'beacon-green' : 'beacon-red'}`}>
                <span className="beacon-pulse"></span>
              </div>
            </div>
          </div>
          <div className="summary-card-value">
            {data?.adblock?.blocked_requests || 0}
          </div>
          <div className="summary-card-subtext">
            Blocked / {((data?.adblock?.block_rules_count || 0) + (data?.adblock?.allow_rules_count || 0)).toLocaleString()} rules
          </div>
        </div>
      </div>

      {/* 2. Inbound stats sorted by data usage */}
      <div>
        <h2 className="section-title">🔌 Active Inbound Listeners</h2>
        {sortedInbounds.length === 0 ? (
          <div className="empty-state">No inbound listeners configured</div>
        ) : (
          <div className="inbounds-grid">
            {sortedInbounds.map((inbound, index) => {
              const badgeClass = inbound.inbound_type.toLowerCase();
              const usage = (inbound.tx_bytes || 0) + (inbound.rx_bytes || 0);
              const chartKey = `inbound-${inbound.name}-${inbound.listen}`;
              const expandKey = `inbound-expand-${inbound.name}-${inbound.listen}-${index}`;
              const isExpanded = expandedItems.has(expandKey);

              return (
                <div key={expandKey} className={`inbound-card ${isExpanded ? 'expanded' : 'collapsed'}`}>
                  <div className="inbound-header" onClick={() => toggleExpand(expandKey)} style={{ cursor: 'pointer', paddingBottom: isExpanded ? '1rem' : '0' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, flex: 1 }}>
                      <div className="inbound-title" style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ flexShrink: 0 }}>🔌</span>
                        <span data-tooltip={inbound.name} style={{ display: 'inline-flex', minWidth: 0 }}>
                          <span className="truncate-text" title={inbound.name}>{inbound.name}</span>
                        </span>
                        <span className={`inbound-badge ${badgeClass}`} style={{ flexShrink: 0 }}>{inbound.inbound_type}</span>
                      </div>
                      <div data-tooltip={inbound.listen} style={{ display: 'flex', minWidth: 0, marginTop: '4px' }}>
                        <div className="inbound-address truncate-text" title={inbound.listen} style={{ width: '100%' }}>Listen: {inbound.listen}</div>
                      </div>
                      {inbound.forwards && inbound.forwards.length > 0 && (
                        <div className="inbound-forwards-row">
                          {inbound.forwards.map((fwd, fIdx) => (
                            <span key={fIdx} className="frpc-forward-tag" title={`Forwarded via frpc server '${fwd.server}' to remote port ${fwd.remote_port}`}>
                              🌐 {fwd.server}:{fwd.remote_port}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', flexShrink: 0, justifyContent: 'center' }}>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        <strong>{formatBytes(usage)}</strong>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                        {inbound.active_connections} conn
                      </div>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="inbound-body">
                      <div className="inbound-stats-list">
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Active Conn</span>
                          <span className="inbound-stat-value" style={{ color: 'var(--accent-blue)' }}>{inbound.active_connections}</span>
                        </div>
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Total Conn</span>
                          <span className="inbound-stat-value">{inbound.total_connections}</span>
                        </div>
                        <div className="inbound-stat-item" style={{ borderTop: '1px solid rgba(255,255,255,0.03)', paddingTop: '8px' }}>
                          <span className="inbound-stat-label">Uploaded</span>
                          <span className="inbound-stat-value" style={{ color: '#ffa726', display: 'flex', flexDirection: 'column', alignItems: 'flex-end' }}>
                            {formatBytes(inbound.tx_bytes)}
                            <span style={{ fontSize: '0.75rem', opacity: 0.8 }}>↑ {formatBytes(inboundSpeeds[chartKey]?.[9]?.tx_speed || 0)}/s</span>
                          </span>
                        </div>
                        <div className="inbound-stat-item" style={{ borderTop: '1px solid rgba(255,255,255,0.03)', paddingTop: '8px' }}>
                          <span className="inbound-stat-label">Downloaded</span>
                          <span className="inbound-stat-value" style={{ color: 'var(--accent-green)', display: 'flex', flexDirection: 'column', alignItems: 'flex-end' }}>
                            {formatBytes(inbound.rx_bytes)}
                            <span style={{ fontSize: '0.75rem', opacity: 0.8 }}>↓ {formatBytes(inboundSpeeds[chartKey]?.[9]?.rx_speed || 0)}/s</span>
                          </span>
                        </div>
                      </div>
                      {inbound.forwards && inbound.forwards.length > 0 && (
                        <div style={{ marginTop: '8px', paddingTop: '8px', borderTop: '1px solid var(--border-subtle)', fontSize: '0.78rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                          <div style={{ fontWeight: 600, marginBottom: '4px', textTransform: 'uppercase', fontSize: '0.7rem' }}>FRPC Remote Forwards</div>
                          {inbound.forwards.map((fwd, fIdx) => (
                            <div key={fIdx} style={{ display: 'flex', justifyContent: 'space-between', padding: '2px 0' }}>
                              <span>{fwd.name || `${inbound.inbound_type}-${fwd.remote_port}`}</span>
                              <span style={{ color: 'var(--accent-blue)', fontWeight: 600 }}>→ {fwd.server}:{fwd.remote_port}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      <div style={{ height: '60px', marginTop: '10px' }}>
                        <ResponsiveContainer width="100%" height="100%">
                          <LineChart data={inboundSpeeds[chartKey] || Array(10).fill({ tx_speed: 0, rx_speed: 0 })}>
                            <Line type="monotone" dataKey="tx_speed" stroke="#ffa726" strokeWidth={2} dot={false} isAnimationActive={false} />
                            <Line type="monotone" dataKey="rx_speed" stroke="var(--accent-green)" strokeWidth={2} dot={false} isAnimationActive={false} />
                            <YAxis hide domain={['auto', 'auto']} />
                            <Tooltip
                              contentStyle={{ backgroundColor: 'rgba(0,0,0,0.8)', border: 'none', borderRadius: '4px', fontSize: '0.75rem', color: '#fff' }}
                              formatter={(value) => `${formatBytes(value)}/s`}
                              labelFormatter={() => ''}
                            />
                          </LineChart>
                        </ResponsiveContainer>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 2.5. FRPC Remote Servers & Forward Tunnels (shown when frpc servers are configured) */}
      {data?.frpc && data.frpc.length > 0 && (
        <div>
          <h2 className="section-title">🌐 FRPC Remote Servers & Forward Tunnels</h2>
          <div className="inbounds-grid">
            {data.frpc.map((srv, idx) => {
              const expandKey = `frpc-expand-${srv.name}-${idx}`;
              const isExpanded = expandedItems.has(expandKey);
              const totalPoolReqs = (srv.pool_hits || 0) + (srv.pool_misses || 0);
              const hitRate = totalPoolReqs > 0 ? ((srv.pool_hits / totalPoolReqs) * 100).toFixed(1) + '%' : '—';
              const registeredCount = (srv.proxies || []).filter(p => p.registered).length;
              const totalProxies = (srv.proxies || []).length;

              return (
                <div key={expandKey} className={`inbound-card ${isExpanded ? 'expanded' : 'collapsed'}`}>
                  <div className="inbound-header" onClick={() => toggleExpand(expandKey)} style={{ cursor: 'pointer', paddingBottom: isExpanded ? '0.8rem' : '0' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, flex: 1 }}>
                      <div className="inbound-title" style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                        <span style={{ flexShrink: 0 }}>🌐</span>
                        <span className="truncate-text" title={srv.name}>{srv.name}</span>
                        {srv.tcp_mux && <span className="inbound-badge socks5" style={{ fontSize: '0.68rem', padding: '2px 7px' }}>yamux</span>}
                        {srv.tls && <span className="inbound-badge shadowsocks" style={{ fontSize: '0.68rem', padding: '2px 7px' }}>tls</span>}
                      </div>
                      <div className="inbound-address truncate-text" title={srv.endpoint} style={{ marginTop: '4px' }}>
                        Endpoint: {srv.endpoint}{srv.user ? ` • User: ${srv.user}` : ''}
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '4px', fontFamily: 'var(--font-mono)' }}>
                        Forwards: {registeredCount}/{totalProxies} active • Pool: {srv.pool_count}{(srv.disconnect_count || 0) > 0 ? ` • Disconnects: ${srv.disconnect_count}` : ''}
                      </div>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', flexShrink: 0 }}>
                      <span className={`status-badge ${srv.connected ? 'status-healthy' : 'status-unhealthy'}`} style={{ padding: '4px 10px', fontSize: '0.7rem' }}>
                        <span className="status-dot"></span>
                        {srv.connected ? 'Connected' : 'Disconnected'}
                      </span>
                      <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '6px', fontFamily: 'var(--font-mono)' }}>
                        {Math.max(0, srv.active_work_conns || 0)} work conn
                      </span>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="inbound-body">
                      <div className="inbound-stats-list">
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Active / Total Work</span>
                          <span className="inbound-stat-value" style={{ color: 'var(--accent-blue)' }}>
                            {Math.max(0, srv.active_work_conns || 0)} / {srv.total_work_conns || 0}
                          </span>
                        </div>
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Work Pool (Hit / Miss)</span>
                          <span className="inbound-stat-value">
                            {srv.pool_hits || 0} / {srv.pool_misses || 0} ({hitRate})
                          </span>
                        </div>
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Last Login</span>
                          <span className="inbound-stat-value" title={srv.last_login_at || ''} style={{ fontSize: '0.8rem' }}>
                            {srv.last_login_at ? new Date(srv.last_login_at).toLocaleString() : '—'}
                          </span>
                        </div>
                        <div className="inbound-stat-item">
                          <span className="inbound-stat-label">Disconnects</span>
                          <span className="inbound-stat-value" style={{ color: (srv.disconnect_count || 0) > 0 ? 'var(--accent-red)' : 'var(--text-secondary)' }}>
                            {srv.disconnect_count || 0}
                          </span>
                        </div>
                        {srv.run_id && (
                          <div className="inbound-stat-item">
                            <span className="inbound-stat-label">Run ID</span>
                            <span className="inbound-stat-value truncate-text" title={srv.run_id} style={{ fontSize: '0.8rem' }}>{srv.run_id}</span>
                          </div>
                        )}
                        {srv.server_version && (
                          <div className="inbound-stat-item">
                            <span className="inbound-stat-label">FRPS Version</span>
                            <span className="inbound-stat-value" style={{ fontSize: '0.8rem' }}>v{srv.server_version}</span>
                          </div>
                        )}
                      </div>

                      {srv.last_error && (
                        <div style={{ marginTop: '8px', padding: '6px 8px', borderRadius: '6px', background: 'rgba(255, 61, 113, 0.1)', color: 'var(--accent-red)', fontSize: '0.75rem', fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                          ⚠️ {srv.last_error}
                        </div>
                      )}

                      {srv.proxies && srv.proxies.length > 0 && (
                        <div style={{ marginTop: '10px', overflowX: 'auto' }}>
                          <div className="history-title" style={{ marginBottom: '6px' }}>Forwarded Inbound Proxies</div>
                          <table className="history-table frpc-proxies-table">
                            <thead>
                              <tr>
                                <th>Local Inbound</th>
                                <th className="frpc-port-col">Port</th>
                                <th className="frpc-status-col">Status</th>
                              </tr>
                            </thead>
                            <tbody>
                              {srv.proxies.map((p, pIdx) => (
                                <tr key={pIdx}>
                                  <td className="frpc-inbound-cell" title={`${p.inbound_type.toUpperCase()} ${p.inbound_listen} (${p.proxy_name})`}>
                                    <span style={{ textTransform: 'uppercase', fontWeight: 600, fontSize: '0.7rem', marginRight: '4px', color: 'var(--accent-blue)' }}>{p.inbound_type}</span>
                                    {p.inbound_listen}
                                  </td>
                                  <td className="frpc-port-col">:{p.remote_port}</td>
                                  <td className={`frpc-status-col ${p.registered ? 'history-success' : 'history-fail'}`} title={p.error || p.remote_addr || ''}>
                                    {p.registered ? '✓ LIVE' : (p.error ? '✗ ERR' : '…')}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* 3. Group and Standalone Backend Stats */}
      <div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem', marginBottom: '1.25rem' }}>
          <h2 className="section-title" style={{ marginBottom: 0 }}>🌳 Backends & Routing Groups</h2>
          <div className="view-tabs">
            <button
              className={`tab-btn ${activeTab === 'all' ? 'active' : ''}`}
              onClick={() => setActiveTab('all')}
            >
              All (Failover order)
            </button>
            <button
              className={`tab-btn ${activeTab === 'groups' ? 'active' : ''}`}
              onClick={() => setActiveTab('groups')}
            >
              Groups
            </button>
            <button
              className={`tab-btn ${activeTab === 'backends' ? 'active' : ''}`}
              onClick={() => setActiveTab('backends')}
            >
              Standalone Backends
            </button>
            <button
              className={`tab-btn ${activeTab === 'filter' ? 'active' : ''}`}
              onClick={() => setActiveTab('filter')}
            >
              Filter Engine
            </button>
            <button
              className={`tab-btn ${activeTab === 'clients' ? 'active' : ''}`}
              onClick={() => setActiveTab('clients')}
            >
              Clients (IP Stats)
            </button>
            <button
              className={`tab-btn ${activeTab === 'domains' ? 'active' : ''}`}
              onClick={() => setActiveTab('domains')}
            >
              Top Domains
            </button>
          </div>
        </div>

        {/* Backend Search Input */}
        <div style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <span style={{ fontSize: '1.1rem' }}>🔍</span>
          <input
            type="text"
            value={backendSearch}
            onChange={(e) => setBackendSearch(e.target.value)}
            placeholder="Search backends (Regex supported)"
            style={{
              padding: '8px 12px',
              borderRadius: '8px',
              border: '1px solid var(--border-subtle)',
              background: 'var(--bg-input)',
              color: 'var(--text-primary)',
              width: '300px',
              outline: 'none',
              fontFamily: 'var(--font-mono)'
            }}
          />
        </div>

        {(activeTab === 'all' || activeTab === 'groups' || activeTab === 'backends') && (
          <div className="tree-container">
            {data?.tree?.map((item, index) => {
              if (activeTab === 'groups' && item.type !== 'group') return null;
              if (activeTab === 'backends' && item.type !== 'backend') return null;

              // Recursive filter function based on backendSearch regex
              const filterTree = (node, regex) => {
                if (!regex) return node;
                if (node.type === 'backend') {
                  return regex.test(node.status.name) ? node : null;
                }
                if (node.type === 'group') {
                  const filteredMembers = (node.members || []).map(m => filterTree(m, regex)).filter(Boolean);
                  if (filteredMembers.length > 0) {
                    return { ...node, members: filteredMembers };
                  }
                  return null;
                }
                return null;
              };

              let searchRegex = null;
              if (backendSearch.trim()) {
                try {
                  searchRegex = new RegExp(backendSearch.trim(), 'i');
                } catch (e) {
                  // Fallback to literal search if regex is invalid
                  const escapeRegExp = (string) => string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                  searchRegex = new RegExp(escapeRegExp(backendSearch.trim()), 'i');
                }
              }

              const filteredItem = filterTree(item, searchRegex);
              if (!filteredItem) return null;

              return renderTreeItem(filteredItem, index);
            })}
            {(!data?.tree || data.tree.length === 0) && (
              <div className="empty-state">No routing hierarchy configured</div>
            )}
          </div>
        )}

        {activeTab === 'clients' && (
          <div className="filter-panel" style={{ background: 'var(--card-bg)', borderRadius: '16px', padding: '1.5rem', border: '1px solid var(--border-color)' }}>
            <h3 style={{ margin: '0 0 1.5rem 0', color: 'var(--text-primary)' }}>Client Traffic Statistics</h3>
            {data?.clients && data.clients.length > 0 ? (
              <div style={{ overflowX: 'auto' }}>
                <table className="history-table" style={{ width: '100%', textAlign: 'left' }}>
                  <thead>
                    <tr>
                      <th>IP Address</th>
                      <th>Total Conn</th>
                      <th>Upload</th>
                      <th>Download</th>
                      <th>Total Bandwidth</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.clients.map((c, idx) => {
                      const totalBandwidth = (c.tx_bytes || 0) + (c.rx_bytes || 0);
                      return (
                        <tr key={idx}>
                          <td style={{ fontWeight: 'bold', fontFamily: 'monospace' }}>{c.ip}</td>
                          <td>{c.total_connections}</td>
                          <td style={{ color: '#ffa726' }}>{formatBytes(c.tx_bytes)}</td>
                          <td style={{ color: 'var(--accent-green)' }}>{formatBytes(c.rx_bytes)}</td>
                          <td style={{ fontWeight: 'bold' }}>{formatBytes(totalBandwidth)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty-state">No client statistics available</div>
            )}
          </div>
        )}

        {activeTab === 'domains' && (
          <div className="filter-panel" style={{ background: 'var(--card-bg)', borderRadius: '16px', padding: '1.5rem', border: '1px solid var(--border-color)' }}>
            <h3 style={{ margin: '0 0 1.5rem 0', color: 'var(--text-primary)' }}>Top Parent Domains</h3>
            {data?.domains && data.domains.length > 0 ? (
              <div style={{ overflowX: 'auto' }}>
                <table className="history-table" style={{ width: '100%', textAlign: 'left' }}>
                  <thead>
                    <tr>
                      <th>Domain</th>
                      <th>Total Conn</th>
                      <th>Upload</th>
                      <th>Download</th>
                      <th>Total Bandwidth</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.domains.map((d, idx) => {
                      const totalBandwidth = (d.tx_bytes || 0) + (d.rx_bytes || 0);
                      return (
                        <tr key={idx}>
                          <td style={{ fontWeight: 'bold' }}>{d.domain}</td>
                          <td>{d.total_connections}</td>
                          <td style={{ color: '#ffa726' }}>{formatBytes(d.tx_bytes)}</td>
                          <td style={{ color: 'var(--accent-green)' }}>{formatBytes(d.rx_bytes)}</td>
                          <td style={{ fontWeight: 'bold' }}>{formatBytes(totalBandwidth)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="empty-state">No domain statistics available</div>
            )}
          </div>
        )}

        {activeTab === 'filter' && (
          <div className="filter-panel" style={{ background: 'var(--card-bg)', borderRadius: '16px', padding: '1.5rem', border: '1px solid var(--border-color)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
              <h3 style={{ margin: 0, color: 'var(--text-primary)' }}>Filter Configuration</h3>
              <label className="toggle-switch" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <span style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>Global Filter</span>
                <div style={{ position: 'relative' }}>
                  <input
                    type="checkbox"
                    checked={data?.adblock?.enabled || false}
                    onChange={handleToggleFilter}
                  />
                  <span className="slider"></span>
                </div>
              </label>
            </div>

            <div style={{ marginBottom: '2rem' }}>
              <h4>Top Blocked Domains</h4>
              {data?.blocked_domains && data.blocked_domains.length > 0 ? (
                <div style={{ overflowX: 'auto' }}>
                  <table className="history-table" style={{ width: '100%', textAlign: 'left' }}>
                    <thead>
                      <tr>
                        <th>Domain</th>
                        <th>Times Blocked</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.blocked_domains.map((d, idx) => (
                        <tr key={idx}>
                          <td style={{ fontWeight: 'bold', color: 'var(--text-primary)' }}>{d.domain}</td>
                          <td style={{ color: '#e57373', fontWeight: 'bold' }}>{d.total_connections}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>No domains blocked yet.</div>
              )}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '2rem' }}>
              {/* Rules List */}
              <div className="filter-list-section">
                <h4>Dynamic Rules ({filterRules.length})</h4>
                <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem', alignItems: 'flex-start' }}>
                  <textarea 
                    value={newRule}
                    onChange={e => setNewRule(e.target.value)}
                    placeholder="e.g. ad.example.com (one per line)"
                    rows={3}
                    style={{ flex: 1, padding: '0.5rem', borderRadius: '8px', border: '1px solid var(--border-subtle)', background: 'var(--bg-card)', color: 'var(--text-primary)', resize: 'vertical' }}
                  />
                  <button onClick={handleAddRule} disabled={isAddingRule} className="tab-btn active" style={{ padding: '0.5rem 1rem', opacity: isAddingRule ? 0.7 : 1, whiteSpace: 'nowrap' }}>
                    {isAddingRule ? 'Rebuilding...' : 'Add Rules'}
                  </button>
                </div>
                <div style={{ maxHeight: '300px', overflowY: 'auto', background: 'rgba(0,0,0,0.2)', borderRadius: '8px', padding: '0.5rem' }}>
                  {filterRules.map(rule => (
                    <div key={rule} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.5rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                      <span>{rule}</span>
                      <button onClick={() => handleDeleteRule(rule)} style={{ background: 'transparent', border: 'none', color: 'var(--accent-red)', cursor: 'pointer' }}>✕</button>
                    </div>
                  ))}
                  {filterRules.length === 0 && <div style={{ color: 'var(--text-secondary)', padding: '1rem', textAlign: 'center' }}>No dynamic rules</div>}
                </div>
              </div>

              {/* URLs List */}
              <div className="filter-list-section">
                <h4>Remote Lists ({filterUrls.length})</h4>
                <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem', flexDirection: 'column' }}>
                  <input 
                    type="text" 
                    value={newUrlTag}
                    onChange={e => setNewUrlTag(e.target.value)}
                    placeholder="Tag / Name (optional)"
                    style={{ width: '100%', padding: '0.5rem', borderRadius: '8px', border: '1px solid var(--border-subtle)', background: 'var(--bg-card)', color: 'var(--text-primary)' }}
                  />
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <input 
                      type="text" 
                      value={newUrl}
                      onChange={e => setNewUrl(e.target.value)}
                      placeholder="e.g. https://example.com/rules.txt"
                      style={{ flex: 1, padding: '0.5rem', borderRadius: '8px', border: '1px solid var(--border-subtle)', background: 'var(--bg-card)', color: 'var(--text-primary)' }}
                    />
                    <button onClick={handleAddUrl} disabled={isAddingUrl} className="tab-btn active" style={{ padding: '0.5rem 1rem', opacity: isAddingUrl ? 0.7 : 1 }}>
                      {isAddingUrl ? 'Fetching...' : 'Add'}
                    </button>
                  </div>
                </div>
                <div style={{ maxHeight: '300px', overflowY: 'auto', background: 'rgba(128,128,128,0.1)', borderRadius: '8px', padding: '0.5rem' }}>
                  {filterUrls.map(item => (
                    <div key={item.url} style={{ display: 'flex', justifyContent: 'space-between', padding: '0.5rem', borderBottom: '1px solid var(--border-subtle)' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', marginRight: '1rem' }}>
                        {item.tag && <span style={{ fontWeight: 'bold', fontSize: '0.9rem', color: 'var(--text-primary)', marginBottom: '4px' }}>{item.tag} <span style={{ fontWeight: 'normal', fontSize: '0.8rem', color: 'var(--text-secondary)', marginLeft: '8px' }}>({item.rule_count?.toLocaleString() || 0} rules)</span></span>}
                        <span style={{ wordBreak: 'break-all', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{item.url}</span>
                      </div>
                      <button onClick={() => handleDeleteUrl(item)} style={{ background: 'transparent', border: 'none', color: 'var(--accent-red)', cursor: 'pointer', alignSelf: 'center', padding: '0.5rem' }}>✕</button>
                    </div>
                  ))}
                  {filterUrls.length === 0 && <div style={{ color: 'var(--text-secondary)', padding: '1rem', textAlign: 'center' }}>No remote lists</div>}
                </div>
              </div>
            </div>

            {/* Test Target Section */}
            <div style={{ marginTop: '2rem', padding: '1rem', background: 'rgba(0,0,0,0.2)', borderRadius: '8px' }}>
              <h4 style={{ margin: '0 0 1rem 0' }}>Test Block Status</h4>
              <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                <input 
                  type="text" 
                  value={checkTarget}
                  onChange={e => { setCheckTarget(e.target.value); setCheckResult(null); }}
                  placeholder="e.g. tracking.example.com or 192.168.1.1"
                  style={{ flex: 1, padding: '0.5rem', borderRadius: '8px', border: '1px solid var(--border-subtle)', background: 'var(--bg-card)', color: 'var(--text-primary)' }}
                />
                <button onClick={handleCheckTarget} disabled={checkResult === 'loading'} className="tab-btn active" style={{ padding: '0.5rem 1rem' }}>
                  {checkResult === 'loading' ? 'Checking...' : 'Check'}
                </button>
                {checkResult && checkResult !== 'loading' && (
                  <span style={{ 
                    marginLeft: '1rem', 
                    padding: '0.25rem 0.75rem', 
                    borderRadius: '4px',
                    background: checkResult.blocked ? 'rgba(255, 61, 113, 0.2)' : 'rgba(0, 227, 150, 0.2)',
                    color: checkResult.blocked ? 'var(--accent-red)' : 'var(--accent-green)',
                    fontWeight: 'bold'
                  }}>
                    {checkResult.blocked ? 'BLOCKED ✕' : 'ALLOWED ✓'}
                  </span>
                )}
              </div>
            </div>

          </div>
        )}
      </div>
    </div>
  );
}

export default App;
