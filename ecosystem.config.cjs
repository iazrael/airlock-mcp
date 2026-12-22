module.exports = {
  apps: [{
    name: "airlock-mcp",
    cwd: __dirname,
    script: "./dist/index.js",
    exec_mode: "fork",
    instances: 1,
    autorestart: true,
    restart_delay: 2000,
    kill_timeout: 10000,
  }],
};
