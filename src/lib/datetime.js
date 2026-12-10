// Unix timestamp conversion, date parsing, timezone conversion, etc.

// Unix timestamp to human readable
const UNIT_DIV = { seconds: 1e-3, milliseconds: 1, microseconds: 1e3, nanoseconds: 1e6 };
const UNIT_ALIAS = { s: 'seconds', sec: 'seconds', second: 'seconds', seconds: 'seconds',
  ms: 'milliseconds', millisecond: 'milliseconds', milliseconds: 'milliseconds',
  us: 'microseconds', microsecond: 'microseconds', microseconds: 'microseconds',
  ns: 'nanoseconds', nanosecond: 'nanoseconds', nanoseconds: 'nanoseconds' };

// Unit implied by the magnitude of a Unix timestamp (dates up to year ~5138).
function unitByMagnitude(abs) {
  if (abs < 1e11) return 'seconds';
  if (abs < 1e14) return 'milliseconds';
  if (abs < 1e17) return 'microseconds';
  return 'nanoseconds';
}

export function fromUnixTimestamp(timestamp, unit = 'seconds') {
  try {
    const raw = String(timestamp ?? '').trim();
    if (!/^[-+]?\d+(\.\d+)?$/.test(raw)) {
      throw new Error(raw ? `"${raw}" is not a number` : 'empty input; enter a Unix timestamp');
    }
    const value = Number(raw);
    const requested = String(unit || 'auto').trim().toLowerCase();
    let resolved = UNIT_ALIAS[requested];
    if (requested !== 'auto' && !resolved) {
      throw new Error('Invalid unit. Use: auto, seconds, milliseconds, microseconds, nanoseconds');
    }
    let detected = false;
    // "seconds" is the default; a value that would be tens of thousands of years
    // away in seconds is clearly ms/us/ns, so detect the unit by magnitude.
    const byMag = unitByMagnitude(Math.abs(value));
    if (!resolved || (resolved === 'seconds' && byMag !== 'seconds')) {
      resolved = byMag;
      detected = true;
    }
    unit = detected ? `${resolved} (detected by magnitude)` : resolved;
    let ms;
    if (resolved === 'seconds') ms = value * 1000;
    else if (/^[-+]?\d+$/.test(raw)) ms = Number(BigInt(raw) / BigInt(UNIT_DIV[resolved])) + (Number(BigInt(raw) % BigInt(UNIT_DIV[resolved])) / UNIT_DIV[resolved]);
    else ms = value / UNIT_DIV[resolved];
    if (resolved === 'milliseconds') ms = value;

    const date = new Date(ms);
    
    return {
      timestamp: timestamp,
      unit: unit,
      date: date.toISOString(),
      utc: date.toUTCString(),
      local: date.toString(),
      epoch: date.getTime(),
      readable: {
        year: date.getFullYear(),
        month: date.getMonth() + 1,
        day: date.getDate(),
        hour: date.getHours(),
        minute: date.getMinutes(),
        second: date.getSeconds(),
        millisecond: date.getMilliseconds(),
        dayOfWeek: date.toLocaleDateString('en-US', { weekday: 'long' }),
        monthName: date.toLocaleDateString('en-US', { month: 'long' })
      }
    };
  } catch (error) {
    return { error: `Invalid timestamp: ${error.message}` };
  }
}

// Human readable to Unix timestamp
export function toUnixTimestamp(dateString, outputUnit = 'seconds') {
  try {
    const date = new Date(dateString);
    if (isNaN(date.getTime())) {
      throw new Error('Invalid date string');
    }
    
    let result;
    const ms = date.getTime();
    
    switch (outputUnit.toLowerCase()) {
      case 'seconds':
        result = Math.floor(ms / 1000);
        break;
      case 'milliseconds':
        result = ms;
        break;
      case 'microseconds':
        result = ms * 1000;
        break;
      case 'nanoseconds':
        result = ms * 1000000;
        break;
      default:
        throw new Error('Invalid unit. Use: seconds, milliseconds, microseconds, nanoseconds');
    }
    
    return {
      input: dateString,
      parsed: date.toISOString(),
      timestamp: result,
      unit: outputUnit
    };
  } catch (error) {
    return { error: `Invalid date: ${error.message}` };
  }
}

// Windows FILETIME to Unix timestamp
export function fromWindowsFiletime(filetime) {
  try {
    // Windows FILETIME is 100-nanosecond intervals since January 1, 1601
    const windowsEpoch = new Date('1601-01-01T00:00:00Z').getTime();
    const unixEpoch = new Date('1970-01-01T00:00:00Z').getTime();
    const epochDiff = unixEpoch - windowsEpoch;
    
    const filetimeMs = parseInt(filetime) / 10000; // Convert to milliseconds
    const unixMs = filetimeMs - epochDiff;
    
    const date = new Date(unixMs);
    
    return {
      filetime: filetime,
      unixTimestamp: Math.floor(unixMs / 1000),
      date: date.toISOString(),
      readable: date.toString()
    };
  } catch (error) {
    return { error: `Invalid FILETIME: ${error.message}` };
  }
}

// Unix timestamp to Windows FILETIME
export function toWindowsFiletime(timestamp, unit = 'seconds') {
  try {
    let ms;
    switch (unit.toLowerCase()) {
      case 'seconds':
        ms = parseInt(timestamp) * 1000;
        break;
      case 'milliseconds':
        ms = parseInt(timestamp);
        break;
      default:
        throw new Error('Invalid unit. Use: seconds or milliseconds');
    }
    
    const windowsEpoch = new Date('1601-01-01T00:00:00Z').getTime();
    const unixEpoch = new Date('1970-01-01T00:00:00Z').getTime();
    const epochDiff = unixEpoch - windowsEpoch;
    
    const filetimeMs = ms + epochDiff;
    const filetime = filetimeMs * 10000; // Convert to 100-nanosecond intervals
    
    return {
      timestamp: timestamp,
      unit: unit,
      filetime: filetime.toString(),
      date: new Date(ms).toISOString()
    };
  } catch (error) {
    return { error: `Invalid timestamp: ${error.message}` };
  }
}

// Parse various date formats
export function parseDateFormats(input) {
  const formats = [
    // ISO formats
    { name: 'ISO 8601', regex: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z?$/ },
    { name: 'ISO Date', regex: /^\d{4}-\d{2}-\d{2}$/ },
    
    // US formats
    { name: 'US Date', regex: /^\d{1,2}\/\d{1,2}\/\d{4}$/ },
    { name: 'US DateTime', regex: /^\d{1,2}\/\d{1,2}\/\d{4} \d{1,2}:\d{2}:\d{2}( [AP]M)?$/ },
    
    // European formats
    { name: 'European Date', regex: /^\d{1,2}\.\d{1,2}\.\d{4}$/ },
    { name: 'UK Date', regex: /^\d{1,2}\/\d{1,2}\/\d{4}$/ },
    
    // RFC formats
    { name: 'RFC 2822', regex: /^[A-Za-z]{3}, \d{1,2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2}/ },
    
    // Unix timestamp
    { name: 'Unix Timestamp (seconds)', regex: /^\d{10}$/ },
    { name: 'Unix Timestamp (milliseconds)', regex: /^\d{13}$/ },
    
    // Other formats
    { name: 'Verbose', regex: /^[A-Za-z]+ \d{1,2}, \d{4}/ }
  ];
  
  const matches = [];
  const trimmed = input.trim();
  
  for (const format of formats) {
    if (format.regex.test(trimmed)) {
      try {
        let date;
        if (format.name.includes('Unix Timestamp')) {
          const unit = format.name.includes('milliseconds') ? 'milliseconds' : 'seconds';
          const result = fromUnixTimestamp(trimmed, unit);
          if (!result.error) {
            date = new Date(result.epoch);
          }
        } else {
          date = new Date(trimmed);
        }
        
        if (date && !isNaN(date.getTime())) {
          matches.push({
            format: format.name,
            parsed: date.toISOString(),
            timestamp: Math.floor(date.getTime() / 1000),
            readable: date.toString()
          });
        }
      } catch (error) {
        // Skip invalid formats
      }
    }
  }
  
  return {
    input: trimmed,
    possibleFormats: matches.length > 0 ? matches : [{ format: 'Unknown', error: 'Could not parse date' }]
  };
}

// Sleep/delay calculation
export function calculateDuration(start, end, unit = 'auto') {
  try {
    const startDate = new Date(start);
    const endDate = new Date(end);
    
    if (isNaN(startDate.getTime()) || isNaN(endDate.getTime())) {
      throw new Error('Invalid date format');
    }
    
    const diffMs = Math.abs(endDate.getTime() - startDate.getTime());
    
    const units = {
      milliseconds: diffMs,
      seconds: diffMs / 1000,
      minutes: diffMs / (1000 * 60),
      hours: diffMs / (1000 * 60 * 60),
      days: diffMs / (1000 * 60 * 60 * 24),
      weeks: diffMs / (1000 * 60 * 60 * 24 * 7),
      months: diffMs / (1000 * 60 * 60 * 24 * 30.44), // Average month
      years: diffMs / (1000 * 60 * 60 * 24 * 365.25)  // Account for leap years
    };
    
    // Human readable breakdown
    const breakdown = {};
    let remaining = diffMs;
    
    const divisions = [
      { name: 'years', ms: 1000 * 60 * 60 * 24 * 365.25 },
      { name: 'months', ms: 1000 * 60 * 60 * 24 * 30.44 },
      { name: 'weeks', ms: 1000 * 60 * 60 * 24 * 7 },
      { name: 'days', ms: 1000 * 60 * 60 * 24 },
      { name: 'hours', ms: 1000 * 60 * 60 },
      { name: 'minutes', ms: 1000 * 60 },
      { name: 'seconds', ms: 1000 }
    ];
    
    for (const div of divisions) {
      const count = Math.floor(remaining / div.ms);
      if (count > 0) {
        breakdown[div.name] = count;
        remaining -= count * div.ms;
      }
    }
    
    if (remaining > 0) {
      breakdown.milliseconds = remaining;
    }
    
    return {
      start: startDate.toISOString(),
      end: endDate.toISOString(),
      duration: units,
      breakdown: breakdown,
      humanReadable: Object.entries(breakdown)
        .map(([unit, value]) => `${value} ${unit}`)
        .join(', ')
    };
  } catch (error) {
    return { error: `Duration calculation failed: ${error.message}` };
  }
}

// Generate timestamps for testing
// The input can be a count ("25"), an end date ("2024-01-15T10:30:00Z"; range
// starts 2020-01-01), or a range "start..end" / "start / end", optionally with
// a count first ("25 2023-01-01..2024-01-01"). The catalogue passes the input as
// the first argument, so a non-numeric first argument is parsed this way.
export function generateTimestamps(count = 10, startDate = null, endDate = null) {
  if (typeof count === 'string') {
    let text = count.trim();
    let n = 10;
    const lead = text.match(/^(\d+)(?:\s+|$)/);
    if (lead && !/^\d{4}-\d{2}/.test(text)) { n = parseInt(lead[1], 10); text = text.slice(lead[0].length).trim(); }
    if (text) {
      const parts = text.split(/\s*(?:\.\.|\s\/\s)\s*/);
      const dates = parts.map(p => new Date(p));
      if (dates.some(d => isNaN(d.getTime())) || parts.length > 2) {
        throw new Error(`Cannot read "${count.trim()}": enter a count (e.g. 10), an end date, or a range like 2023-01-01..2024-01-01`);
      }
      if (parts.length === 2) { startDate = parts[0]; endDate = parts[1]; } else { endDate = parts[0]; }
    }
    count = n;
  }
  count = Number(count);
  if (!Number.isInteger(count) || count < 1 || count > 10000) throw new Error('Count must be an integer 1-10000');
  const start = startDate ? new Date(startDate) : new Date('2020-01-01');
  const end = endDate ? new Date(endDate) : new Date();
  if (end.getTime() < start.getTime()) throw new Error('The range end is before its start');
  
  const range = end.getTime() - start.getTime();
  const timestamps = [];
  
  for (let i = 0; i < count; i++) {
    const randomTime = start.getTime() + Math.random() * range;
    const date = new Date(randomTime);
    
    timestamps.push({
      index: i + 1,
      timestamp: Math.floor(randomTime / 1000),
      timestampMs: randomTime,
      iso: date.toISOString(),
      readable: date.toString(),
      filetime: toWindowsFiletime(Math.floor(randomTime / 1000)).filetime
    });
  }
  
  return {
    count: count,
    range: { start: start.toISOString(), end: end.toISOString() },
    timestamps: timestamps.sort((a, b) => a.timestamp - b.timestamp)
  };
}

// Export all datetime functions
export const datetime = {
  fromUnixTimestamp,
  toUnixTimestamp,
  fromWindowsFiletime,
  toWindowsFiletime,
  parseDateFormats,
  calculateDuration,
  generateTimestamps
};