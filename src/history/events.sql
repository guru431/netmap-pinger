SELECT p.*, h.node_name,
       CASE WHEN p.id<0 THEN 0 ELSE h.initial END AS initial,
       CASE WHEN p.id<0 THEN 'Нет измерений после последнего замера' ELSE h.detail END AS detail,
       max(0,coalesce(p.ended_at,?2)-p.started_at) AS duration,
       max(0,p.display_end-p.display_start) AS display_duration,
       CASE WHEN p.interrupted THEN 'gap' WHEN p.id>0 AND p.ended_at IS NOT NULL THEN (
           SELECT n.status FROM history n WHERE n.map_id=?1 AND n.node_id=p.node_id
             AND n.target=p.target AND n.started_at=p.ended_at
             AND n.id>p.id ORDER BY n.id LIMIT 1
       ) END AS next_status
FROM page p JOIN history h ON h.id=abs(p.id) AND h.map_id=?1
ORDER BY p.started_at DESC, p.id DESC
