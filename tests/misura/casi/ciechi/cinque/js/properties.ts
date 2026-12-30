import { Router, type Request, type Response, type NextFunction } from 'express';
import { Prisma, PrismaClient } from '@prisma/client';

type PropertyRow = { id: number; title: string; city: string; price: number };

interface PropertyFilters {
  text?: string;
  cities: string[];
  maxPrice?: number;
  descending: boolean;
}

function toList(value: unknown): string[] {
  const values: unknown[] = Array.isArray(value) ? value : [value];
  return values.filter((item): item is string => typeof item === 'string' && item !== '').slice(0, 20);
}

function readFilters(query: Request['query']): PropertyFilters {
  const maxPrice = Number(query.maxPrice);
  return {
    text: typeof query.q === 'string' ? query.q.slice(0, 80) : undefined,
    cities: toList(query.city),
    maxPrice: Number.isInteger(maxPrice) && maxPrice > 0 && maxPrice < 1e9 ? maxPrice : undefined,
    descending: query.order === 'desc',
  };
}

function whereClause({ text, cities, maxPrice }: PropertyFilters): Prisma.Sql {
  const conditions: Prisma.Sql[] = [Prisma.sql`p.published = true`];
  if (text) conditions.push(Prisma.sql`p.title ILIKE ${`%${text}%`}`);
  if (cities.length > 0) conditions.push(Prisma.sql`p.city IN (${Prisma.join(cities)})`);
  if (maxPrice !== undefined) conditions.push(Prisma.sql`p.price <= ${maxPrice}`);
  return Prisma.sql`WHERE ${Prisma.join(conditions, ' AND ')}`;
}

export function propertiesRouter(prisma: PrismaClient): Router {
  const router = Router();

  router.get('/properties', async (req: Request, res: Response, next: NextFunction) => {
    try {
      const filters = readFilters(req.query);
      const direction = filters.descending ? Prisma.sql`DESC` : Prisma.sql`ASC`;
      const rows = await prisma.$queryRaw<PropertyRow[]>`
        SELECT p.id, p.title, p.city, p.price
        FROM properties p
        ${whereClause(filters)}
        ORDER BY p.price ${direction}
        LIMIT 50
      `;
      res.json({ properties: rows });
    } catch (error) {
      next(error);
    }
  });

  return router;
}
