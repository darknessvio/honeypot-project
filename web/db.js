'use strict';

require('dotenv').config();
const mongoose = require('mongoose');

mongoose.set('sanitizeFilter', true);
mongoose.set('strictQuery', true);

const uri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/remnants';

mongoose.connection.on('error', error => {
  console.error('MongoDB connection error:', error.message);
});

async function connect() {
  if (mongoose.connection.readyState === 1) return mongoose.connection;
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });
  console.log(`Connected to MongoDB database "${mongoose.connection.name}".`);
  return mongoose.connection;
}

async function disconnect() {
  if (mongoose.connection.readyState !== 0) await mongoose.disconnect();
}

function installGracefulShutdown(server) {
  let shuttingDown = false;
  const shutdown = signal => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; closing web server and MongoDB connection.`);
    server.close(async error => {
      if (error) {
        console.error('Failed to close web server:', error.message);
        process.exitCode = 1;
      }
      try {
        await disconnect();
      } catch (disconnectError) {
        console.error('Failed to close MongoDB connection:', disconnectError.message);
        process.exitCode = 1;
      }
      process.exit();
    });
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

module.exports = { connect, disconnect, installGracefulShutdown, mongoose };
