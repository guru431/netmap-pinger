-- Project a stopped collector's unobserved tail as a gap without changing the last sample.
-- Leave names and details out of the sort. Load them only for the selected page.
WITH observations AS (
    SELECT id,node_id,target,status,started_at,last_at,ended_at,0 AS interrupted
    FROM history INDEXED BY /*closed_index*/
    WHERE map_id=?1 AND ended_at>=?4 AND started_at<=min(?2,?5) /*objects*/
    UNION ALL
    SELECT id,node_id,target,status,started_at,last_at,ended_at,
           (status NOT IN ('paused','unmonitored','unknown','gap') AND last_at<?2-?3)
    FROM history INDEXED BY history_open
    WHERE map_id=?1 AND ended_at IS NULL AND started_at<=min(?2,?5) /*objects*/
), intervals AS (
    SELECT id,node_id,target,status,started_at,last_at,
           CASE WHEN interrupted THEN last_at ELSE ended_at END AS ended_at,
           interrupted FROM observations
    UNION ALL
    SELECT -id,node_id,target,'gap',last_at,?2,NULL,0 FROM observations WHERE interrupted
), page AS (
    SELECT intervals.*, max(started_at,?4) AS display_start, min(coalesce(ended_at,?2),?5,?2) AS display_end
    FROM intervals
    WHERE ((started_at<min(?2,?5) AND coalesce(ended_at,?2)>max(started_at,?4)) OR
           (last_at=started_at AND coalesce(ended_at,?2)=started_at AND started_at BETWEEN ?4 AND ?2
            AND started_at<?5 AND status IN ('up','down','partial','error')))
      AND (target='')=(?8='node')
      AND (NOT ?10 OR status IN ('down','partial','error','gap','stale'))
      AND (?11 IS NULL OR status=?11)
      AND (?12 IS NULL OR (started_at,id)<(?12,?13))
    ORDER BY started_at DESC, id DESC LIMIT ?14
)
/*report*/
