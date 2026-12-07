exports.parse = (query) => {
  const out = {};
  for (const pair of query.split('&')) {
    const [key, value] = pair.split('=');
    out[key] = value;
  }
  return out;
};
