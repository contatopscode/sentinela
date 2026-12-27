import fastify from 'fastify';
import orders from './orders.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.register(orders);
