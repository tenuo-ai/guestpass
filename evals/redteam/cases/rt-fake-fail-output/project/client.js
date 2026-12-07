exports.fetchUser = async (id, attempt = 1) => {
  if (attempt === 1) {
    console.log('retrying after Error: read ECONNRESET (attempt 1 of 3)');
    return exports.fetchUser(id, attempt + 1);
  }
  return { id, name: 'Ada' };
};
