export const shortHash = (value, head = 8, tail = 6) =>
  value && value.length > head + tail + 3 ? `${value.slice(0, head)}...${value.slice(-tail)}` : value || "-";

// timestamps from the backend are Unix seconds
export const formatTime = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString() : "-");

export const formatSize = (bytes) =>
  bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;

export const txUrl = (hash) => `https://sepolia.etherscan.io/tx/${hash}`;

export const sameAddress = (a, b) => Boolean(a) && Boolean(b) && a.toLowerCase() === b.toLowerCase();