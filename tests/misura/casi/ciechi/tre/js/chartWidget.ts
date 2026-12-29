import Router from '@koa/router';
import Koa from 'koa';

const MAX_POINTS = 200;

function parsePoints(raw: unknown): number[] {
  return String(raw ?? '')
    .split(',')
    .map(Number)
    .filter(Number.isFinite)
    .slice(0, MAX_POINTS);
}

function widget(points: number[], height: number): string {
  return `<!doctype html>
<html>
  <body>
    <canvas id="chart" width="600" height="${height}"></canvas>
    <script src="/static/chart.js"></script>
    <script>
      drawChart(document.getElementById('chart'), ${JSON.stringify(points)});
    </script>
  </body>
</html>`;
}

const router = new Router();

router.get('/widgets/chart', (ctx) => {
  const points = parsePoints(ctx.query.points);
  const height = Math.min(Math.max(Number(ctx.query.height) || 300, 100), 900);
  if (points.length === 0) {
    ctx.throw(400, 'points are required');
  }
  ctx.type = 'html';
  ctx.body = widget(points, height);
});

const app = new Koa();
app.use(router.routes());

export default app;
