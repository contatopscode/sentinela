import fastify from 'fastify';
import orders from './orders.js';

const app = fastify();
app.register(orders);
