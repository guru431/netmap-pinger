-- Project a stopped collector's unobserved tail as a gap without changing the last sample.
WITH observations AS (
    SELECT *, 0 AS interrupted FROM history
    WHERE map_id=?1 AND ended_at>=?4 AND started_at<=min(?2,?5)
    UNION ALL
    SELECT *, (status NOT IN ('paused','unmonitored','unknown','gap') AND last_at<?2-?3)
    FROM history WHERE map_id=?1 AND ended_at IS NULL AND started_at<=min(?2,?5)
), intervals AS (
    SELECT id,node_id,node_name,target,status,started_at,last_at,
           CASE WHEN interrupted THEN last_at ELSE ended_at END AS ended_at,
           initial,detail,interrupted FROM observations
    UNION ALL
    SELECT -id,node_id,node_name,target,'gap',last_at,?2,NULL,0,
           'Нет измерений после последнего замера',0 FROM observations WHERE interrupted
)
SELECT intervals.*, max(started_at,?4) AS display_start, min(coalesce(ended_at,?2),?5,?2) AS display_end,
       max(0,coalesce(ended_at,?2)-started_at) AS duration,
       max(0,min(coalesce(ended_at,?2),?5,?2)-max(started_at,?4)) AS display_duration,
       CASE WHEN interrupted THEN 'gap' WHEN id>0 AND ended_at IS NOT NULL THEN (
           SELECT h.status FROM history h WHERE h.map_id=?1 AND h.node_id=intervals.node_id
             AND h.target=intervals.target AND h.started_at=intervals.ended_at
             AND h.id>intervals.id ORDER BY h.id LIMIT 1
       ) END AS next_status
FROM intervals
WHERE ((started_at<min(?2,?5) AND coalesce(ended_at,?2)>max(started_at,?4)) OR
       (last_at=started_at AND coalesce(ended_at,?2)=started_at AND started_at BETWEEN ?4 AND ?2
        AND started_at<?5 AND status IN ('up','down','partial','error')))
  AND (?6 IS NULL OR node_id=?6)
  AND (?7 IS NULL OR node_id IN (SELECT value FROM json_each(?7)))
  AND (target='')=(?8='node') AND (?9 IS NULL OR target=?9)
  AND (NOT ?10 OR status IN ('down','partial','error','gap','stale'))
  AND (?11 IS NULL OR status=?11)
  AND (?12 IS NULL OR (started_at,id)<(?12,?13))
ORDER BY started_at DESC, id DESC LIMIT ?14
