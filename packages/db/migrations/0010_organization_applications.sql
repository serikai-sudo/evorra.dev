CREATE TABLE "organization_applications" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"legal_name" text NOT NULL,
	"jurisdiction" text NOT NULL,
	"registration_number" text NOT NULL,
	"applicant" text NOT NULL,
	"confirmation" uuid DEFAULT gen_random_uuid() NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"reviewer" text,
	"reviewed_at" timestamp with time zone,
	"workspace_id" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "organization_application_decision" CHECK ((
      ("organization_applications"."status" = 'pending' AND "organization_applications"."reviewer" IS NULL AND "organization_applications"."reviewed_at" IS NULL AND "organization_applications"."workspace_id" IS NULL)
      OR ("organization_applications"."status" IN ('approved','rejected') AND "organization_applications"."reviewer" IS NOT NULL AND "organization_applications"."reviewer" <> "organization_applications"."applicant"
      AND "organization_applications"."reviewed_at" IS NOT NULL AND ("organization_applications"."status" = 'approved') = ("organization_applications"."workspace_id" IS NOT NULL))
    ))
);
ALTER TABLE "organization_applications" ADD CONSTRAINT "organization_applications_applicant_operator_accounts_sub_fk" FOREIGN KEY ("applicant") REFERENCES "public"."operator_accounts"("sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "organization_applications" ADD CONSTRAINT "organization_applications_reviewer_operator_accounts_sub_fk" FOREIGN KEY ("reviewer") REFERENCES "public"."operator_accounts"("sub") ON DELETE no action ON UPDATE no action;
ALTER TABLE "organization_applications" ADD CONSTRAINT "organization_applications_workspace_id_workspaces_id_fk" FOREIGN KEY ("workspace_id") REFERENCES "public"."workspaces"("id") ON DELETE no action ON UPDATE no action;
CREATE UNIQUE INDEX "organization_application_pending" ON "organization_applications" USING btree ("applicant") WHERE "organization_applications"."status" = 'pending';
CREATE UNIQUE INDEX "organization_application_verified" ON "organization_applications" USING btree ("jurisdiction","registration_number") WHERE "organization_applications"."status" = 'approved';
