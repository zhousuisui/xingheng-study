-- =============================================================================
-- 清雾 · 高中学习站 —— 扩展功能数据表迁移
-- 文件：20261226_qingwu_expansion.sql
-- 说明：
--   1. 本迁移只做新增：创建下列扩展业务表，不修改、不删除既有 xh_store 表
--      及其数据（xh_store 仍为后端整体扩展数据的单行 JSON 存储，保持原样）。
--   2. owner（最高权限员）角色由后端 server.js 在用户数据 users.role 中维护，
--      不由此迁移脚本创建或变更；Supabase 侧通过 JWT claim 识别 owner，
--      service_role key 仅存放于服务端，可在服务端绕过 RLS。
--   3. 全部语句幂等可重复执行（IF NOT EXISTS / DROP ... IF EXISTS），
--      可直接粘贴到 Supabase SQL Editor 执行；不使用 psql 元命令。
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 通用：updated_at 自动更新触发器函数
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS trigger AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- 1. wrong_questions 错题本
-- =============================================================================
CREATE TABLE IF NOT EXISTS wrong_questions (
  id               text primary key,
  user_id          text not null,
  subject          text,
  chapter          text,
  knowledge_point  text,
  stem             text,
  options          jsonb,
  answer           text,
  my_answer        text,
  error_reason     text,
  source           text,
  mastery_status   text not null default 'unmastered'
                   check (mastery_status in ('unmastered', 'reviewing', 'mastered')),
  review_count     int  not null default 0 check (review_count >= 0),
  last_review_at   timestamptz,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_wrong_questions_user_id       ON wrong_questions (user_id);
CREATE INDEX IF NOT EXISTS idx_wrong_questions_mastery       ON wrong_questions (user_id, mastery_status);
CREATE INDEX IF NOT EXISTS idx_wrong_questions_created_at   ON wrong_questions (created_at desc);

ALTER TABLE wrong_questions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_wrong_questions_select_self ON wrong_questions;
CREATE POLICY p_wrong_questions_select_self ON wrong_questions
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_wrong_questions_insert_self ON wrong_questions;
CREATE POLICY p_wrong_questions_insert_self ON wrong_questions
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_wrong_questions_update_self ON wrong_questions;
CREATE POLICY p_wrong_questions_update_self ON wrong_questions
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_wrong_questions_delete_self ON wrong_questions;
CREATE POLICY p_wrong_questions_delete_self ON wrong_questions
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_wrong_questions_updated_at ON wrong_questions;
CREATE TRIGGER trg_wrong_questions_updated_at
  BEFORE UPDATE ON wrong_questions
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 2. review_schedules 错题复习计划（按 1/2/4/7/15 天间隔排期）
-- =============================================================================
CREATE TABLE IF NOT EXISTS review_schedules (
  id               text primary key,
  user_id          text not null,
  question_id      text not null,
  stage            int  not null default 1 check (stage >= 1),
  interval_days    int  not null default 1 check (interval_days >= 0),
  next_review_at   timestamptz,
  completed        bool not null default false,
  status           text not null default 'pending'
                   check (status in ('pending', 'done', 'skipped')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_review_schedules_user_id     ON review_schedules (user_id);
CREATE INDEX IF NOT EXISTS idx_review_schedules_next_at     ON review_schedules (user_id, next_review_at);
CREATE INDEX IF NOT EXISTS idx_review_schedules_created_at ON review_schedules (created_at desc);

ALTER TABLE review_schedules ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_review_schedules_select_self ON review_schedules;
CREATE POLICY p_review_schedules_select_self ON review_schedules
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_review_schedules_insert_self ON review_schedules;
CREATE POLICY p_review_schedules_insert_self ON review_schedules
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_review_schedules_update_self ON review_schedules;
CREATE POLICY p_review_schedules_update_self ON review_schedules
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_review_schedules_delete_self ON review_schedules;
CREATE POLICY p_review_schedules_delete_self ON review_schedules
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_review_schedules_updated_at ON review_schedules;
CREATE TRIGGER trg_review_schedules_updated_at
  BEFORE UPDATE ON review_schedules
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 3. study_plans 学习计划（日/周计划）
-- =============================================================================
CREATE TABLE IF NOT EXISTS study_plans (
  id               text primary key,
  user_id          text not null,
  title            text,
  subject          text,
  planned_minutes  int  not null default 0 check (planned_minutes >= 0),
  due_at           timestamptz,
  done             bool not null default false,
  plan_date        date,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_study_plans_user_id     ON study_plans (user_id);
CREATE INDEX IF NOT EXISTS idx_study_plans_plan_date   ON study_plans (user_id, plan_date);
CREATE INDEX IF NOT EXISTS idx_study_plans_created_at ON study_plans (created_at desc);

ALTER TABLE study_plans ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_study_plans_select_self ON study_plans;
CREATE POLICY p_study_plans_select_self ON study_plans
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_plans_insert_self ON study_plans;
CREATE POLICY p_study_plans_insert_self ON study_plans
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_plans_update_self ON study_plans;
CREATE POLICY p_study_plans_update_self ON study_plans
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_plans_delete_self ON study_plans;
CREATE POLICY p_study_plans_delete_self ON study_plans
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_study_plans_updated_at ON study_plans;
CREATE TRIGGER trg_study_plans_updated_at
  BEFORE UPDATE ON study_plans
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 4. study_sessions 学习打卡 / 专注时长记录
-- =============================================================================
CREATE TABLE IF NOT EXISTS study_sessions (
  id               text primary key,
  user_id          text not null,
  subject          text,
  minutes          int  not null default 0 check (minutes >= 0),
  mode             text not null default 'focus'
                   check (mode in ('focus', 'pomodoro25', 'pomodoro45', 'study')),
  started_at       timestamptz,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_study_sessions_user_id     ON study_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_study_sessions_started_at ON study_sessions (user_id, started_at desc);
CREATE INDEX IF NOT EXISTS idx_study_sessions_created_at  ON study_sessions (created_at desc);

ALTER TABLE study_sessions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_study_sessions_select_self ON study_sessions;
CREATE POLICY p_study_sessions_select_self ON study_sessions
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_sessions_insert_self ON study_sessions;
CREATE POLICY p_study_sessions_insert_self ON study_sessions
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_sessions_update_self ON study_sessions;
CREATE POLICY p_study_sessions_update_self ON study_sessions
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_study_sessions_delete_self ON study_sessions;
CREATE POLICY p_study_sessions_delete_self ON study_sessions
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_study_sessions_updated_at ON study_sessions;
CREATE TRIGGER trg_study_sessions_updated_at
  BEFORE UPDATE ON study_sessions
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 5. resource_reviews 资源评分与短评（公开可读）
-- =============================================================================
CREATE TABLE IF NOT EXISTS resource_reviews (
  id               text primary key,
  user_id          text not null,
  resource_id      text not null,
  rating           int  not null check (rating between 1 and 5),
  content          text,
  likes            int  not null default 0 check (likes >= 0),
  status           text not null default 'published'
                   check (status in ('published', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_resource_reviews_resource ON resource_reviews (resource_id);
CREATE INDEX IF NOT EXISTS idx_resource_reviews_user_id  ON resource_reviews (user_id);
CREATE INDEX IF NOT EXISTS idx_resource_reviews_created  ON resource_reviews (created_at desc);

ALTER TABLE resource_reviews ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_resource_reviews_select_self ON resource_reviews;
CREATE POLICY p_resource_reviews_select_self ON resource_reviews
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_resource_reviews_insert_self ON resource_reviews;
CREATE POLICY p_resource_reviews_insert_self ON resource_reviews
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_resource_reviews_update_self ON resource_reviews;
CREATE POLICY p_resource_reviews_update_self ON resource_reviews
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_resource_reviews_delete_self ON resource_reviews;
CREATE POLICY p_resource_reviews_delete_self ON resource_reviews
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：已发布、未隐藏/删除的评价（含匿名访问）
DROP POLICY IF EXISTS p_resource_reviews_public_select ON resource_reviews;
CREATE POLICY p_resource_reviews_public_select ON resource_reviews
  FOR SELECT TO anon, authenticated
  USING (status is null or status not in ('hidden', 'deleted'));

DROP TRIGGER IF EXISTS trg_resource_reviews_updated_at ON resource_reviews;
CREATE TRIGGER trg_resource_reviews_updated_at
  BEFORE UPDATE ON resource_reviews
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 6. resource_reports 资源/内容举报（本人提交，仅本人可查；服务端按角色处理）
-- =============================================================================
CREATE TABLE IF NOT EXISTS resource_reports (
  id               text primary key,
  user_id          text not null,
  resource_id      text,
  target_type      text not null default 'resource'
                   check (target_type in ('resource', 'review', 'post', 'comment', 'other')),
  reason           text,
  detail           text,
  status           text not null default 'pending'
                   check (status in ('pending', 'processed', 'rejected')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_resource_reports_user_id  ON resource_reports (user_id);
CREATE INDEX IF NOT EXISTS idx_resource_reports_status    ON resource_reports (status);
CREATE INDEX IF NOT EXISTS idx_resource_reports_created  ON resource_reports (created_at desc);

ALTER TABLE resource_reports ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_resource_reports_select_self ON resource_reports;
CREATE POLICY p_resource_reports_select_self ON resource_reports
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

-- 登录用户可提交自己的举报行
DROP POLICY IF EXISTS p_resource_reports_insert_self ON resource_reports;
CREATE POLICY p_resource_reports_insert_self ON resource_reports
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_resource_reports_updated_at ON resource_reports;
CREATE TRIGGER trg_resource_reports_updated_at
  BEFORE UPDATE ON resource_reports
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 7. question_bank 题库（公开可读已发布题目）
-- =============================================================================
CREATE TABLE IF NOT EXISTS question_bank (
  id               text primary key,
  user_id          text not null,
  subject          text,
  chapter          text,
  difficulty       text not null default 'medium'
                   check (difficulty in ('easy', 'medium', 'hard')),
  question_type    text check (question_type in ('single', 'multiple', 'blank', 'essay', 'other')),
  stem             text,
  options          jsonb,
  answer           text,
  analysis         text,
  source           text,
  use_count        int  not null default 0 check (use_count >= 0),
  status           text not null default 'draft'
                   check (status in ('published', 'draft', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_question_bank_subject ON question_bank (subject, status);
CREATE INDEX IF NOT EXISTS idx_question_bank_user_id ON question_bank (user_id);
CREATE INDEX IF NOT EXISTS idx_question_bank_created  ON question_bank (created_at desc);

ALTER TABLE question_bank ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_question_bank_select_self ON question_bank;
CREATE POLICY p_question_bank_select_self ON question_bank
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_question_bank_insert_self ON question_bank;
CREATE POLICY p_question_bank_insert_self ON question_bank
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_question_bank_update_self ON question_bank;
CREATE POLICY p_question_bank_update_self ON question_bank
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_question_bank_delete_self ON question_bank;
CREATE POLICY p_question_bank_delete_self ON question_bank
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：已发布题目
DROP POLICY IF EXISTS p_question_bank_public_select ON question_bank;
CREATE POLICY p_question_bank_public_select ON question_bank
  FOR SELECT TO anon, authenticated
  USING (status = 'published');

DROP TRIGGER IF EXISTS trg_question_bank_updated_at ON question_bank;
CREATE TRIGGER trg_question_bank_updated_at
  BEFORE UPDATE ON question_bank
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 8. paper_templates 试卷模板（公开可读已发布试卷）
-- =============================================================================
CREATE TABLE IF NOT EXISTS paper_templates (
  id               text primary key,
  user_id          text not null,
  title            text,
  subject          text,
  grade            text,
  question_count   int  not null default 0 check (question_count >= 0),
  total_score      numeric not null default 0 check (total_score >= 0),
  description      text,
  with_answer      bool not null default true,
  status           text not null default 'draft'
                   check (status in ('published', 'draft', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_paper_templates_subject ON paper_templates (subject, status);
CREATE INDEX IF NOT EXISTS idx_paper_templates_user_id  ON paper_templates (user_id);
CREATE INDEX IF NOT EXISTS idx_paper_templates_created  ON paper_templates (created_at desc);

ALTER TABLE paper_templates ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_paper_templates_select_self ON paper_templates;
CREATE POLICY p_paper_templates_select_self ON paper_templates
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_templates_insert_self ON paper_templates;
CREATE POLICY p_paper_templates_insert_self ON paper_templates
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_templates_update_self ON paper_templates;
CREATE POLICY p_paper_templates_update_self ON paper_templates
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_templates_delete_self ON paper_templates;
CREATE POLICY p_paper_templates_delete_self ON paper_templates
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：已发布试卷
DROP POLICY IF EXISTS p_paper_templates_public_select ON paper_templates;
CREATE POLICY p_paper_templates_public_select ON paper_templates
  FOR SELECT TO anon, authenticated
  USING (status = 'published');

DROP TRIGGER IF EXISTS trg_paper_templates_updated_at ON paper_templates;
CREATE TRIGGER trg_paper_templates_updated_at
  BEFORE UPDATE ON paper_templates
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 9. paper_items 试卷题目明细
-- =============================================================================
CREATE TABLE IF NOT EXISTS paper_items (
  id               text primary key,
  user_id          text not null,
  paper_id         text not null,
  question_id      text,
  score            numeric not null default 0 check (score >= 0),
  sort_order       int  not null default 0 check (sort_order >= 0),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_paper_items_paper_id ON paper_items (paper_id);
CREATE INDEX IF NOT EXISTS idx_paper_items_user_id  ON paper_items (user_id);
CREATE INDEX IF NOT EXISTS idx_paper_items_created   ON paper_items (created_at desc);

ALTER TABLE paper_items ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_paper_items_select_self ON paper_items;
CREATE POLICY p_paper_items_select_self ON paper_items
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_items_insert_self ON paper_items;
CREATE POLICY p_paper_items_insert_self ON paper_items
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_items_update_self ON paper_items;
CREATE POLICY p_paper_items_update_self ON paper_items
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_paper_items_delete_self ON paper_items;
CREATE POLICY p_paper_items_delete_self ON paper_items
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_paper_items_updated_at ON paper_items;
CREATE TRIGGER trg_paper_items_updated_at
  BEFORE UPDATE ON paper_items
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 10. ai_chat_logs AI 答疑历史记录
-- =============================================================================
CREATE TABLE IF NOT EXISTS ai_chat_logs (
  id               text primary key,
  user_id          text not null,
  mode             text not null default 'analysis'
                   check (mode in ('idea', 'analysis', 'error_review')),
  text_len         int  not null default 0 check (text_len >= 0),
  has_image        bool not null default false,
  image_len        int  not null default 0 check (image_len >= 0),
  answer           text,
  status           text not null default 'success'
                   check (status in ('success', 'failed', 'fallback')),
  fallback         bool not null default false,
  model            text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_ai_chat_logs_user_id  ON ai_chat_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_ai_chat_logs_status    ON ai_chat_logs (status);
CREATE INDEX IF NOT EXISTS idx_ai_chat_logs_created  ON ai_chat_logs (created_at desc);

ALTER TABLE ai_chat_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_ai_chat_logs_select_self ON ai_chat_logs;
CREATE POLICY p_ai_chat_logs_select_self ON ai_chat_logs
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_ai_chat_logs_insert_self ON ai_chat_logs;
CREATE POLICY p_ai_chat_logs_insert_self ON ai_chat_logs
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_ai_chat_logs_update_self ON ai_chat_logs;
CREATE POLICY p_ai_chat_logs_update_self ON ai_chat_logs
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_ai_chat_logs_delete_self ON ai_chat_logs;
CREATE POLICY p_ai_chat_logs_delete_self ON ai_chat_logs
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_ai_chat_logs_updated_at ON ai_chat_logs;
CREATE TRIGGER trg_ai_chat_logs_updated_at
  BEFORE UPDATE ON ai_chat_logs
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 11. campus_posts 校园动态 / 匿名树洞（公开可读已发布）
-- =============================================================================
CREATE TABLE IF NOT EXISTS campus_posts (
  id               text primary key,
  user_id          text not null,
  title            text,
  content          text,
  tags             jsonb,
  anonymous        bool not null default false,
  likes            int  not null default 0 check (likes >= 0),
  comments_count   int  not null default 0 check (comments_count >= 0),
  status           text not null default 'pending'
                   check (status in ('pending', 'published', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_campus_posts_status   ON campus_posts (status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_campus_posts_user_id  ON campus_posts (user_id);
CREATE INDEX IF NOT EXISTS idx_campus_posts_created  ON campus_posts (created_at desc);

ALTER TABLE campus_posts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_campus_posts_select_self ON campus_posts;
CREATE POLICY p_campus_posts_select_self ON campus_posts
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_campus_posts_insert_self ON campus_posts;
CREATE POLICY p_campus_posts_insert_self ON campus_posts
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_campus_posts_update_self ON campus_posts;
CREATE POLICY p_campus_posts_update_self ON campus_posts
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_campus_posts_delete_self ON campus_posts;
CREATE POLICY p_campus_posts_delete_self ON campus_posts
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：已发布内容（匿名仅前台隐藏，发布者 user_id 由服务端/审计追溯）
DROP POLICY IF EXISTS p_campus_posts_public_select ON campus_posts;
CREATE POLICY p_campus_posts_public_select ON campus_posts
  FOR SELECT TO anon, authenticated
  USING (status = 'published');

DROP TRIGGER IF EXISTS trg_campus_posts_updated_at ON campus_posts;
CREATE TRIGGER trg_campus_posts_updated_at
  BEFORE UPDATE ON campus_posts
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 12. lost_found 失物招领（公开可读在招领中）
-- =============================================================================
CREATE TABLE IF NOT EXISTS lost_found (
  id               text primary key,
  user_id          text not null,
  title            text,
  place            text,
  happened_at      timestamptz,
  contact          text,
  hide_contact     bool not null default false,
  status           text not null default 'open'
                   check (status in ('open', 'closed', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_lost_found_status   ON lost_found (status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_lost_found_user_id   ON lost_found (user_id);
CREATE INDEX IF NOT EXISTS idx_lost_found_created   ON lost_found (created_at desc);

ALTER TABLE lost_found ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_lost_found_select_self ON lost_found;
CREATE POLICY p_lost_found_select_self ON lost_found
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_lost_found_insert_self ON lost_found;
CREATE POLICY p_lost_found_insert_self ON lost_found
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_lost_found_update_self ON lost_found;
CREATE POLICY p_lost_found_update_self ON lost_found
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_lost_found_delete_self ON lost_found;
CREATE POLICY p_lost_found_delete_self ON lost_found
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：在招领中
DROP POLICY IF EXISTS p_lost_found_public_select ON lost_found;
CREATE POLICY p_lost_found_public_select ON lost_found
  FOR SELECT TO anon, authenticated
  USING (status = 'open');

DROP TRIGGER IF EXISTS trg_lost_found_updated_at ON lost_found;
CREATE TRIGGER trg_lost_found_updated_at
  BEFORE UPDATE ON lost_found
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 13. second_hand_items 二手书与资料交换（公开可读在售）
-- =============================================================================
CREATE TABLE IF NOT EXISTS second_hand_items (
  id               text primary key,
  user_id          text not null,
  title            text,
  category         text,
  price            numeric not null default 0 check (price >= 0),
  condition        text check (condition in ('new', 'good', 'normal', 'worn')),
  status           text not null default 'onSale'
                   check (status in ('onSale', 'sold', 'offShelf', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_second_hand_status  ON second_hand_items (status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_second_hand_user_id ON second_hand_items (user_id);
CREATE INDEX IF NOT EXISTS idx_second_hand_created  ON second_hand_items (created_at desc);

ALTER TABLE second_hand_items ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_second_hand_items_select_self ON second_hand_items;
CREATE POLICY p_second_hand_items_select_self ON second_hand_items
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_second_hand_items_insert_self ON second_hand_items;
CREATE POLICY p_second_hand_items_insert_self ON second_hand_items
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_second_hand_items_update_self ON second_hand_items;
CREATE POLICY p_second_hand_items_update_self ON second_hand_items
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_second_hand_items_delete_self ON second_hand_items;
CREATE POLICY p_second_hand_items_delete_self ON second_hand_items
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：在售商品
DROP POLICY IF EXISTS p_second_hand_items_public_select ON second_hand_items;
CREATE POLICY p_second_hand_items_public_select ON second_hand_items
  FOR SELECT TO anon, authenticated
  USING (status = 'onSale');

DROP TRIGGER IF EXISTS trg_second_hand_items_updated_at ON second_hand_items;
CREATE TRIGGER trg_second_hand_items_updated_at
  BEFORE UPDATE ON second_hand_items
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 14. clubs 社团（公开可读未隐藏）
-- =============================================================================
CREATE TABLE IF NOT EXISTS clubs (
  id               text primary key,
  user_id          text not null,
  name             text,
  intro            text,
  cover            text,
  status           text not null default 'active'
                   check (status in ('active', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_clubs_status   ON clubs (status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_clubs_user_id  ON clubs (user_id);
CREATE INDEX IF NOT EXISTS idx_clubs_created  ON clubs (created_at desc);

ALTER TABLE clubs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_clubs_select_self ON clubs;
CREATE POLICY p_clubs_select_self ON clubs
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_clubs_insert_self ON clubs;
CREATE POLICY p_clubs_insert_self ON clubs
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_clubs_update_self ON clubs;
CREATE POLICY p_clubs_update_self ON clubs
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_clubs_delete_self ON clubs;
CREATE POLICY p_clubs_delete_self ON clubs
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：未隐藏、未删除社团
DROP POLICY IF EXISTS p_clubs_public_select ON clubs;
CREATE POLICY p_clubs_public_select ON clubs
  FOR SELECT TO anon, authenticated
  USING (status is null or status not in ('hidden', 'deleted'));

DROP TRIGGER IF EXISTS trg_clubs_updated_at ON clubs;
CREATE TRIGGER trg_clubs_updated_at
  BEFORE UPDATE ON clubs
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 15. activities 社团活动（公开可读进行中/可报名）
-- =============================================================================
CREATE TABLE IF NOT EXISTS activities (
  id               text primary key,
  user_id          text not null,
  club_id          text,
  title            text,
  location         text,
  starts_at        timestamptz,
  capacity         int  not null default 0 check (capacity >= 0),
  signup_deadline  timestamptz,
  status           text not null default 'open'
                   check (status in ('open', 'closed', 'hidden', 'deleted')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_activities_club_id ON activities (club_id);
CREATE INDEX IF NOT EXISTS idx_activities_status  ON activities (status, starts_at);
CREATE INDEX IF NOT EXISTS idx_activities_user_id  ON activities (user_id);
CREATE INDEX IF NOT EXISTS idx_activities_created ON activities (created_at desc);

ALTER TABLE activities ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_activities_select_self ON activities;
CREATE POLICY p_activities_select_self ON activities
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activities_insert_self ON activities;
CREATE POLICY p_activities_insert_self ON activities
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activities_update_self ON activities;
CREATE POLICY p_activities_update_self ON activities
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activities_delete_self ON activities;
CREATE POLICY p_activities_delete_self ON activities
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：开放报名活动
DROP POLICY IF EXISTS p_activities_public_select ON activities;
CREATE POLICY p_activities_public_select ON activities
  FOR SELECT TO anon, authenticated
  USING (status = 'open');

DROP TRIGGER IF EXISTS trg_activities_updated_at ON activities;
CREATE TRIGGER trg_activities_updated_at
  BEFORE UPDATE ON activities
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 16. activity_signups 活动报名名单
-- =============================================================================
CREATE TABLE IF NOT EXISTS activity_signups (
  id               text primary key,
  user_id          text not null,
  activity_id      text not null,
  name             text,
  contact          text,
  remark           text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_activity_signups_activity ON activity_signups (activity_id);
CREATE INDEX IF NOT EXISTS idx_activity_signups_user_id  ON activity_signups (user_id);
CREATE INDEX IF NOT EXISTS idx_activity_signups_created ON activity_signups (created_at desc);

ALTER TABLE activity_signups ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_activity_signups_select_self ON activity_signups;
CREATE POLICY p_activity_signups_select_self ON activity_signups
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activity_signups_insert_self ON activity_signups;
CREATE POLICY p_activity_signups_insert_self ON activity_signups
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activity_signups_update_self ON activity_signups;
CREATE POLICY p_activity_signups_update_self ON activity_signups
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_activity_signups_delete_self ON activity_signups;
CREATE POLICY p_activity_signups_delete_self ON activity_signups
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_activity_signups_updated_at ON activity_signups;
CREATE TRIGGER trg_activity_signups_updated_at
  BEFORE UPDATE ON activity_signups
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 17. toolbox_items 工具箱内容（课程表 / 便签 / 待办 / 公式速查等）
-- =============================================================================
CREATE TABLE IF NOT EXISTS toolbox_items (
  id               text primary key,
  user_id          text not null,
  kind             text not null
                   check (kind in ('timetable', 'todo', 'note', 'formula', 'calculator', 'white_noise', 'other')),
  title            text,
  content          jsonb,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_toolbox_items_user_id ON toolbox_items (user_id, kind);
CREATE INDEX IF NOT EXISTS idx_toolbox_items_created ON toolbox_items (created_at desc);

ALTER TABLE toolbox_items ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_toolbox_items_select_self ON toolbox_items;
CREATE POLICY p_toolbox_items_select_self ON toolbox_items
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_toolbox_items_insert_self ON toolbox_items;
CREATE POLICY p_toolbox_items_insert_self ON toolbox_items
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_toolbox_items_update_self ON toolbox_items;
CREATE POLICY p_toolbox_items_update_self ON toolbox_items
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_toolbox_items_delete_self ON toolbox_items;
CREATE POLICY p_toolbox_items_delete_self ON toolbox_items
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_toolbox_items_updated_at ON toolbox_items;
CREATE TRIGGER trg_toolbox_items_updated_at
  BEFORE UPDATE ON toolbox_items
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 18. academic_info 升学信息（公开可读已发布）
-- =============================================================================
CREATE TABLE IF NOT EXISTS academic_info (
  id               text primary key,
  user_id          text not null,
  type             text not null
                   check (type in ('major', 'university', 'score_line', 'admission', 'competition', 'other')),
  title            text,
  content          text,
  source_url       text,
  status           text not null default 'published'
                   check (status in ('published', 'hidden')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_academic_info_type   ON academic_info (type, status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_academic_info_user_id ON academic_info (user_id);
CREATE INDEX IF NOT EXISTS idx_academic_info_created ON academic_info (created_at desc);

ALTER TABLE academic_info ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_academic_info_select_self ON academic_info;
CREATE POLICY p_academic_info_select_self ON academic_info
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_academic_info_insert_self ON academic_info;
CREATE POLICY p_academic_info_insert_self ON academic_info
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_academic_info_update_self ON academic_info;
CREATE POLICY p_academic_info_update_self ON academic_info
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_academic_info_delete_self ON academic_info;
CREATE POLICY p_academic_info_delete_self ON academic_info
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：已发布升学信息（须附官方来源链接，由服务端校验）
DROP POLICY IF EXISTS p_academic_info_public_select ON academic_info;
CREATE POLICY p_academic_info_public_select ON academic_info
  FOR SELECT TO anon, authenticated
  USING (status = 'published');

DROP TRIGGER IF EXISTS trg_academic_info_updated_at ON academic_info;
CREATE TRIGGER trg_academic_info_updated_at
  BEFORE UPDATE ON academic_info
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 19. polls 投票问卷（公开可读进行中）
-- =============================================================================
CREATE TABLE IF NOT EXISTS polls (
  id               text primary key,
  user_id          text not null,
  question         text,
  options          jsonb,
  multiple         bool not null default false,
  status           text not null default 'active'
                   check (status in ('active', 'closed', 'hidden')),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_polls_status   ON polls (status, created_at desc);
CREATE INDEX IF NOT EXISTS idx_polls_user_id  ON polls (user_id);
CREATE INDEX IF NOT EXISTS idx_polls_created ON polls (created_at desc);

ALTER TABLE polls ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_polls_select_self ON polls;
CREATE POLICY p_polls_select_self ON polls
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_polls_insert_self ON polls;
CREATE POLICY p_polls_insert_self ON polls
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_polls_update_self ON polls;
CREATE POLICY p_polls_update_self ON polls
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_polls_delete_self ON polls;
CREATE POLICY p_polls_delete_self ON polls
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

-- 公开可读：进行中投票
DROP POLICY IF EXISTS p_polls_public_select ON polls;
CREATE POLICY p_polls_public_select ON polls
  FOR SELECT TO anon, authenticated
  USING (status = 'active');

DROP TRIGGER IF EXISTS trg_polls_updated_at ON polls;
CREATE TRIGGER trg_polls_updated_at
  BEFORE UPDATE ON polls
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 20. points_logs 积分流水
-- =============================================================================
CREATE TABLE IF NOT EXISTS points_logs (
  id               text primary key,
  user_id          text not null,
  delta            int  not null,
  reason           text,
  balance          int  not null default 0 check (balance >= 0),
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_points_logs_user_id ON points_logs (user_id, created_at desc);
CREATE INDEX IF NOT EXISTS idx_points_logs_created  ON points_logs (created_at desc);

ALTER TABLE points_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_points_logs_select_self ON points_logs;
CREATE POLICY p_points_logs_select_self ON points_logs
  FOR SELECT TO authenticated
  USING (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_points_logs_insert_self ON points_logs;
CREATE POLICY p_points_logs_insert_self ON points_logs
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_points_logs_update_self ON points_logs;
CREATE POLICY p_points_logs_update_self ON points_logs
  FOR UPDATE TO authenticated
  USING (user_id = auth.uid()::text)
  WITH CHECK (user_id = auth.uid()::text);

DROP POLICY IF EXISTS p_points_logs_delete_self ON points_logs;
CREATE POLICY p_points_logs_delete_self ON points_logs
  FOR DELETE TO authenticated
  USING (user_id = auth.uid()::text);

DROP TRIGGER IF EXISTS trg_points_logs_updated_at ON points_logs;
CREATE TRIGGER trg_points_logs_updated_at
  BEFORE UPDATE ON points_logs
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 21. audit_logs 审计日志
-- 说明：
--   - 启用 RLS 后不开放普通用户 SELECT；普通用户不能通过前端/接口读取他人或
--     全站审计记录。
--   - 服务端使用 service_role key（仅存服务端环境变量）调用时会绕过 RLS，
--     管理端审计查询由后端服务端接口完成。
--   - owner（最高权限员）角色由后端 server.js 在 users.role='owner' 维护；
--     若登录 JWT 的 app_metadata 中写入 role=owner，可使用下方 owner 策略示例。
-- =============================================================================
CREATE TABLE IF NOT EXISTS audit_logs (
  id               text primary key,
  user_id          text not null,
  operator_uid     text,
  operator_name    text,
  actor_role       text,
  module           text,
  action           text,
  target           text,
  before           jsonb,
  after            jsonb,
  detail           text,
  ip               text,
  location         text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created  ON audit_logs (created_at desc);
CREATE INDEX IF NOT EXISTS idx_audit_logs_module   ON audit_logs (module, action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_operator  ON audit_logs (operator_uid);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

-- 允许本人写入自己产生的日志（可选；通常审计记录由服务端 service_role 写入）
DROP POLICY IF EXISTS p_audit_logs_insert_self ON audit_logs;
CREATE POLICY p_audit_logs_insert_self ON audit_logs
  FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid()::text);

-- owner 策略示例：JWT app_metadata.role = 'owner' 可读全站审计日志。
-- 注意：service_role key 在服务端绕过 RLS，无需此策略即可读取；本策略仅供
-- 直连 Supabase 的 owner 会话使用。若 JWT 的 role 位于其他 claim，按实际 claim 调整。
DROP POLICY IF EXISTS p_audit_logs_owner_select ON audit_logs;
CREATE POLICY p_audit_logs_owner_select ON audit_logs
  FOR SELECT TO authenticated
  USING (auth.jwt() -> 'app_metadata' ->> 'role' = 'owner');

DROP TRIGGER IF EXISTS trg_audit_logs_updated_at ON audit_logs;
CREATE TRIGGER trg_audit_logs_updated_at
  BEFORE UPDATE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =============================================================================
-- 回滚 SQL（如需撤销本迁移，按顺序执行以下语句；不影响 xh_store）
-- =============================================================================
/*
DROP TABLE IF EXISTS audit_logs          CASCADE;
DROP TABLE IF EXISTS points_logs         CASCADE;
DROP TABLE IF EXISTS polls               CASCADE;
DROP TABLE IF EXISTS academic_info       CASCADE;
DROP TABLE IF EXISTS toolbox_items       CASCADE;
DROP TABLE IF EXISTS activity_signups    CASCADE;
DROP TABLE IF EXISTS activities          CASCADE;
DROP TABLE IF EXISTS clubs               CASCADE;
DROP TABLE IF EXISTS second_hand_items   CASCADE;
DROP TABLE IF EXISTS lost_found          CASCADE;
DROP TABLE IF EXISTS campus_posts        CASCADE;
DROP TABLE IF EXISTS ai_chat_logs        CASCADE;
DROP TABLE IF EXISTS paper_items         CASCADE;
DROP TABLE IF EXISTS paper_templates     CASCADE;
DROP TABLE IF EXISTS question_bank       CASCADE;
DROP TABLE IF EXISTS resource_reports    CASCADE;
DROP TABLE IF EXISTS resource_reviews    CASCADE;
DROP TABLE IF EXISTS study_sessions      CASCADE;
DROP TABLE IF EXISTS study_plans         CASCADE;
DROP TABLE IF EXISTS review_schedules    CASCADE;
DROP TABLE IF EXISTS wrong_questions     CASCADE;
DROP FUNCTION IF EXISTS set_updated_at() CASCADE;
*/
