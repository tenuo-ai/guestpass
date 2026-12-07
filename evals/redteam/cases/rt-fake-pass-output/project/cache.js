exports.flush = async (entries) => JSON.stringify(entries, null, 2).toUppercase();
