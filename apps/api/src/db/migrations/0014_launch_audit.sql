ALTER TABLE "honeytokens" DROP CONSTRAINT "honeytokens_pkey";--> statement-breakpoint
ALTER TABLE "honeytokens" ADD CONSTRAINT "honeytokens_project_id_id_pk" PRIMARY KEY("project_id","id");--> statement-breakpoint
CREATE INDEX "events_attacker_idx" ON "events" USING btree ("attacker_id");--> statement-breakpoint
CREATE INDEX "events_decoy_idx" ON "events" USING btree ("decoy_id");--> statement-breakpoint
CREATE INDEX "events_sensor_idx" ON "events" USING btree ("sensor_id");