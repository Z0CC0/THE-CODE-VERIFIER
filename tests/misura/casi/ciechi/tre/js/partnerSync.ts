import axios from 'axios';
import express, { NextFunction, Request, Response } from 'express';
import Joi from 'joi';

const syncSchema = Joi.object({
  host: Joi.string().valid('orders.example.com', 'stock.example.com').required(),
  resource: Joi.string().pattern(/^[a-z]{1,30}$/).required(),
  since: Joi.date().iso().required(),
});

const validate =
  (schema: Joi.ObjectSchema) => (req: Request, res: Response, next: NextFunction) => {
    const { value, error } = schema.validate(req.body);
    if (error) {
      res.status(400).json({ error: error.message });
      return;
    }
    req.body = value;
    next();
  };

const app = express();
app.use(express.json());

app.post('/sync', validate(syncSchema), async (req: Request, res: Response) => {
  const { host, resource, since } = req.body;
  try {
    const { data } = await axios.get(`https://${host}/api/${resource}`, {
      params: { since: since.toISOString() },
      timeout: 10_000,
      maxRedirects: 0,
    });
    res.json({ received: Array.isArray(data) ? data.length : 0 });
  } catch {
    res.status(502).json({ error: 'partner not reachable' });
  }
});

export default app;
