const config = require('./config.json');

function port() {
  return config.port;
}

module.exports = { port };
