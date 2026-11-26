# API alignment notes

This file records the API gaps identified in the team's review notes. The course's Part B running-skeleton instructions ask for a small connected slice; they do not require the full API surface to be implemented in this demonstration. The currently implemented endpoints are listed in the root README.

## Items to reconcile in SRS 3.1.4 and the SDD

| Review item | Required follow-up |
| --- | --- |
| User-management endpoints are missing for FR-2.7.2 | Add the required user operations and define their request/response fields, authorization, and error responses. |
| `POST /reports` is missing for the Generate Report action | Add the endpoint and specify report inputs, output format, and behavior. |
| `GET /admin/jobs` is missing for the job list | Add the endpoint and define job status fields and access control. |
| SDD adds `/admin/threshold/apply` and other routes absent from SRS 3.1.4 | Copy the agreed SDD endpoints into SRS 3.1.4 so the documents describe one contract. |
| `PUT /admin/config` and `/admin/threshold/apply` both change the threshold | Keep one canonical operation. The proposed choice is `PUT /admin/config` with the threshold in its request body; remove the duplicate apply route from both documents. |

The proposed route choice is a consistency recommendation from the review notes. Confirm its request schema and authorization against the full SRS/SDD before treating the endpoint list as final. These routes are intentionally not represented as implemented features in this small running skeleton.
