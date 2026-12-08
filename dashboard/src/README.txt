# RESQNET dashboard refresh

## Files
Replace these files in `D:\RESQNET\dashboard\src`:
- `App.tsx`
- `App.css`
- `index.css`

## Run
```powershell
cd D:\RESQNET\dashboard
npm.cmd run build
npm.cmd run test
npm.cmd run dev
```

## Notes
- Uses the existing `DashboardData`, `SosAlert`, gateway URL helpers, and data source.
- OpenStreetMap markers are shown only for backend alerts with valid `LOCATION_AVAILABLE` coordinates.
- The map is centered on Mangaluru only as an empty-map starting view; it does not place demo alerts there.
- Acknowledge uses the existing optional `acknowledgeAlert` method.
- Assignment, escalation and resolution are deliberately not implemented because no backend API contract for those actions was present in the inspected source.
- Leaflet map tiles require internet access. The rest of the dashboard can render without map tiles.
