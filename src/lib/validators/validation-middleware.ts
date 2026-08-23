// Validation Middleware Factory
// Creates middleware functions from Zod schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { ZodSchema, ZodError } from 'zod';
import { Request } from 'bun';

export function validateBody<T>(schema: ZodSchema<T>) {
  return async (request: Request): Promise<{ success: true; data: T } | { success: false; error: ValidationError }> => {
    try {
      const body = await request.json();
      const data = schema.parse(body);
      return { success: true, data };
    } catch (error) {
      if (error instanceof ZodError) {
        return {
          success: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Request validation failed',
            details: error.errors.map(e => ({
              field: e.path.join('.'),
              message: e.message,
              code: e.code,
            })),
          },
        };
      }
      throw error;
    }
  };
}

export function validateQuery<T>(schema: ZodSchema<T>) {
  return (url: URL): { success: true; data: T } | { success: false; error: ValidationError } => {
    try {
      const params = Object.fromEntries(url.searchParams.entries());
      const data = schema.parse(params);
      return { success: true, data };
    } catch (error) {
      if (error instanceof ZodError) {
        return {
          success: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Query parameter validation failed',
            details: error.errors.map(e => ({
              field: e.path.join('.'),
              message: e.message,
            })),
          },
        };
      }
      throw error;
    }
  };
}

interface ValidationError {
  code: string;
  message: string;
  details: Array<{ field: string; message: string; code?: string }>;
}

// Standard error response helper
export function validationErrorResponse(validationError: ValidationError, statusCode: number = 400): Response {
  return new Response(JSON.stringify({
    success: false,
    error: validationError,
    timestamp: new Date().toISOString(),
  }), {
    status: statusCode,
    headers: { 'Content-Type': 'application/json' },
  });
}
